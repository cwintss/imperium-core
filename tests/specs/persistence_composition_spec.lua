-- SPDX-License-Identifier: MPL-2.0
local dir = arg[0]:match("^(.*[/\\])") or "./"
local Persistence = assert(loadfile(dir .. "../src/imperium-core/Server/Persistence.lua"))()

local function settings()
    return { enabled = true, host = "127.0.0.1", port = 5432, database = "imperium",
        roles = { write = "w_app", read = "r_app", recon = "c_app" }, pool = { write = 10, read = 4 } }
end

local function harness(opts)
    opts = opts or {}
    local h = { opened = {}, closed = 0, saves = {}, calls = {} }
    local function handle(info, pool)
        local db = { info = info, pool = pool }
        function db:Close() h.closed = h.closed + 1 end
        function db:SelectAsync(sql, done, ...)
            h.calls[#h.calls + 1] = { sql = sql, args = { ... } }
            if h.asyncReply then return h.asyncReply(sql, done, ...) end
            done({})
        end
        function db:Select(sql, ...)
            h.calls[#h.calls + 1] = { sql = sql, args = { ... }, sync = true }
            if h.syncReply then return h.syncReply(sql, ...) end
            return { { used = "0", allowed = nil } }
        end
        h.opened[#h.opened + 1] = db
        return db
    end
    local fakes = {
        ["AccountWriter.lua"] = { new = function(d)
            h.writerDeps = d
            return {
                Start = function()
                    if opts.writerFails then d.connectLiveness(); return false, "UNKNOWN" end
                    d.connectLiveness(); d.connect(); return true
                end,
                ValidateActivation = function() return true end,
                MapAccount = function() return true end,
                PrepareCharacterCreation = function(_, payload)
                    assert(payload.schema == 1 and payload.value == 0); return { operationId = "op-create" } end,
                CreateCharacter = function() return { characterId = "42" } end,
                AcknowledgeCharacterCreation = function() h.acked = true; return true end,
            }
        end },
        ["CharacterOwnership.lua"] = { new = function() return { Close = function() h.ownerClosed = true end } end },
        ["CharacterLifecycle.lua"] = { new = function(writer, resolve, openSave)
            h.openSave = openSave
            return {
                Select = function(session, character) h.selected = { session, character }; return { status = "SELECTED" } end,
                Activate = function() return { status = "ACTIVE", version = "3",
                    payload = { schema = 2, value = 5, document = { core = { name = "H" }, modules = {} } } } end,
                Save = function(session, request, done)
                    h.saves[#h.saves + 1] = { session = session, request = request, done = done }
                    if h.rejectNext then h.rejectNext = nil; return { status = "REJECTED", code = "X" } end
                    return { status = "PENDING" }
                end,
                Unload = function() h.unloaded = true; return true end,
                EndSession = function(session) h.ended = session; return true end,
                Close = function() h.lifecycleClosed = true; return true end,
            }
        end },
        ["CharacterOperations.lua"] = {}, ["PersistenceAuthorization.lua"] = {},
        ["PersistenceAdapter.lua"] = {}, ["PersistenceJournal.lua"] = {},
    }
    local player = {}
    local operations = 0
    h.service = Persistence.Start({
        settings = opts.settings or settings(),
        require = function(name) return assert(fakes[name], name) end,
        openDatabase = handle,
        identity = {
            ResolveTrustedBinding = function() end,
            ResolveRemoteSender = function(p)
                if p == player then return { sessionId = "s1", engineAccountId = "acct-1" } end
            end,
        },
        sessions = { Get = function() end },
        schedule = function() end, cancel = function() end,
        getRuntimeState = function() return "RUNNING" end, getGeneration = function() return "g" end,
        document = { Decode = function() end },
        json = { Decode = function(text)
            if text == '{"name":"Ayaka","surname":"Senju"}' then return { name = "Ayaka", surname = "Senju" } end
            error("bad json")
        end },
        newOperationId = function() operations = operations + 1; return "op-" .. operations end,
        report = function(code) h.report = code end,
    })
    h.player = player
    return h
end

return function(suite)
    suite:test("persistence composition stays NOT_CONFIGURED without enabled settings", function()
        local h = harness({ settings = { enabled = false } })
        assert(h.service.State == "NOT_CONFIGURED" and #h.opened == 0)
    end)
    suite:test("persistence composition fails closed when the writer cannot start", function()
        local h = harness({ writerFails = true })
        assert(h.service.State == "UNAVAILABLE" and h.service.Reason == "UNKNOWN")
        assert(#h.opened == 1 and h.closed == 1 and h.report == "persistence_writer_unavailable")
        assert(h.service.Characters == nil)
    end)
    suite:test("persistence composition opens loopback pools without credentials", function()
        local h = harness()
        assert(h.service.State == "READY")
        local roles = {}
        for _, db in ipairs(h.opened) do
            assert(db.info:find("host=127.0.0.1 port=5432 dbname=imperium", 1, true), db.info)
            assert(db.info:find("keepalives=1", 1, true) and not db.info:lower():find("password", 1, true))
            roles[#roles + 1] = db.info:match("user=(%S+)") .. ":" .. db.pool
        end
        assert(table.concat(roles, ",") == "w_app:1,w_app:10,r_app:4,w_app:2,c_app:1", table.concat(roles, ","))
        assert(h.writerDeps.document and type(h.openSave) == "function")
    end)
    suite:test("persistence registration lookup maps rows and failures", function()
        local h = harness()
        h.asyncReply = function(sql, done) done({ { status = "PENDING", code = "ABCDEF12" } }) end
        local got
        h.service.CheckRegistration("acct-1", function(status, code) got = { status, code } end)
        assert(got[1] == "PENDING" and got[2] == "ABCDEF12")
        assert(h.calls[1].sql:find("check_v1", 1, true) and h.calls[1].args[1] == "acct-1")
        h.asyncReply = function(_, done) done(nil, "DB_DOWN") end
        h.service.CheckRegistration("acct-1", function(status) got = { status } end)
        assert(got[1] == "UNAVAILABLE")
    end)
    suite:test("persistence registration decisions use the maintenance pool", function()
        local h = harness()
        local reg = h.service.Registration
        h.asyncReply = function(sql, done, target, action, reference)
            assert(sql:find("decide_v1", 1, true))
            done({ { status = action == "APPROVE" and "CHANGED" or "UNCHANGED" } })
        end
        local got
        reg.Approve("ABCDEF12", "console", function(status) got = status end)
        assert(got == "CHANGED")
        local last = h.calls[#h.calls]
        assert(last.args[1] == "ABCDEF12" and last.args[2] == "APPROVE" and last.args[3] == "console")
        reg.Revoke("acct-1", "console", function(status) got = status end)
        assert(got == "UNCHANGED" and h.calls[#h.calls].args[2] == "REVOKE")
        local before = #h.calls
        reg.Approve("bad\ntarget", "console", function(status) got = status end)
        assert(got == "REJECTED" and #h.calls == before, "invalid target never reaches SQL")
        h.asyncReply = function(sql, done)
            assert(sql:find("pending_v1", 1, true))
            done({ { code = "ABCDEF12", subject = "acct-9", last_seen_at = "t" } })
        end
        local pending
        reg.Pending(function(list) pending = list end)
        assert(pending[1].code == "ABCDEF12" and pending[1].subject == "acct-9")
        h.asyncReply = function(_, done) done(nil, "DB_DOWN") end
        reg.Approve("ABCDEF12", "console", function(status) got = status end)
        assert(got == "UNAVAILABLE")
    end)
    suite:test("persistence recovery sweeps, summarizes and settles through the maintenance pool", function()
        local h = harness()
        local rec = h.service.Recovery
        h.asyncReply = function(sql, done, ref)
            assert(sql:find("sweep_lost_runtimes_v1", 1, true) and ref == "startup")
            done({ { runtime_id = "a", outcome = "LOST" }, { runtime_id = "b", outcome = "ORIGIN_ACTIVE" },
                { runtime_id = "c", outcome = "LOST" } })
        end
        local counts
        rec.Sweep("startup", function(result) counts = result end)
        assert(counts.LOST == 2 and counts.ORIGIN_ACTIVE == 1)
        local db = h.opened[#h.opened]
        assert(db.info:match("user=(%S+)") == "c_app", "recovery uses the RECON_APP pool")
        h.asyncReply = function(sql, done)
            assert(sql:find("recovery_summary_v1", 1, true))
            done({ { active_runtimes = "1", unknown_pending = "2", dirty_writers = "3" } })
        end
        local summary
        rec.Summary(function(result) summary = result end)
        assert(summary.activeRuntimes == 1 and summary.unknownPending == 2 and summary.dirtyWriters == 3)
        h.asyncReply = function(sql, done)
            assert(sql:find("recovery_status_v1", 1, true))
            done({ { operation_id = "op", character_id = "7", writer_state = "DIRTY", receipt = "ABSENT",
                origin = "CLOSED:LIVENESS_LOST" } })
        end
        local list
        rec.Status(function(result) list = result end)
        assert(list[1].operationId == "op" and list[1].origin == "CLOSED:LIVENESS_LOST")
        local op = "0f8fad5b-d9cb-469f-a165-70867728950e"
        h.asyncReply = function(sql, done, operation, ref)
            assert(sql:find("settle_v1", 1, true) and operation == op and ref == "console")
            done({ { status = "ABORTED", code = "ABORTED" } })
        end
        local got
        rec.Settle(op, "console", function(status, code) got = { status, code } end)
        assert(got[1] == "ABORTED" and got[2] == "ABORTED")
        local before = #h.calls
        rec.Settle("not-an-op", "console", function(status) got = { status } end)
        assert(got[1] == "REJECTED")
        rec.Settle(op, "bad ref", function(status) got = { status } end)
        assert(got[1] == "REJECTED")
        rec.Sweep("bad\nref", function(result, why) got = { result, why } end)
        assert(got[1] == nil and got[2] == "REJECTED" and #h.calls == before, "invalid input never reaches SQL")
        h.asyncReply = function(_, done) done(nil, "DB_DOWN") end
        rec.Settle(op, "console", function(status) got = { status } end)
        assert(got[1] == "UNAVAILABLE")
        rec.Summary(function(result, why) got = { result, why } end)
        assert(got[1] == nil and got[2] == "UNAVAILABLE")
    end)
    suite:test("persistence characters list, create, enter, save and leave", function()
        local h = harness()
        local chars = h.service.Characters
        h.asyncReply = function(sql, done, subject)
            assert(sql:find("list_v2", 1, true) and subject == "acct-1")
            done({ { character_id = "42", character_version = "3", core = '{"name":"Ayaka","surname":"Senju"}' } })
        end
        local listed
        chars.List(h.player, function(list) listed = list end)
        assert(listed[1].characterId == "42" and listed[1].version == "3" and listed[1].core.surname == "Senju")
        assert(chars.Create(h.player) == "42" and h.acked)
        local entered = assert(chars.Enter(h.player, "42"))
        assert(entered.version == "3" and entered.document.core.name == "H")
        local doc = { core = { name = "H2" }, modules = {} }
        local first
        chars.Save(h.player, doc, function(outcome) first = outcome end)
        local request = h.saves[1].request
        assert(request.expectedVersion == "3" and request.payload.schema == 2 and request.payload.value == 5)
        assert(request.payload.document == doc and request.operationId == "op-1")
        local busy
        chars.Save(h.player, doc, function(outcome) busy = outcome end)
        assert(busy.code == "SAVE_IN_PROGRESS" and #h.saves == 1)
        h.saves[1].done({ status = "COMMITTED" })
        assert(first.status == "COMMITTED")
        chars.Save(h.player, doc, function() end)
        assert(h.saves[2].request.expectedVersion == "4", "version advances after a commit")
        h.saves[2].done({ status = "UNKNOWN" })
        h.rejectNext = true
        local rejected
        chars.Save(h.player, doc, function(outcome) rejected = outcome end)
        assert(rejected.status == "REJECTED" and h.saves[3].request.expectedVersion == "4")
        assert(chars.Leave(h.player) and h.unloaded)
        local after
        chars.Save(h.player, doc, function(outcome) after = outcome end)
        assert(after.code == "NOT_ENTERED")
    end)
    suite:test("persistence character slots, slot-full create and bad identity blocks", function()
        local h = harness()
        local chars = h.service.Characters
        h.asyncReply = function(sql, done, subject)
            if sql:find("slots_v1", 1, true) then return done({ { used = "1", allowed = "1" } }) end
            assert(sql:find("list_v2", 1, true))
            done({ { character_id = "7", character_version = "2", core = "not json" } })
        end
        local slots
        chars.Slots(h.player, function(result) slots = result end)
        assert(slots.used == 1 and slots.allowed == 1)
        local listed
        chars.List(h.player, function(list) listed = list end)
        assert(listed[1].characterId == "7" and next(listed[1].core) == nil, "undecodable core is shown empty")
        h.syncReply = function(sql) assert(sql:find("slots_v1", 1, true)); return { { used = "1", allowed = "1" } } end
        local id, why = chars.Create(h.player)
        assert(id == nil and why == "SLOTS_FULL" and not h.acked, "a full account never prepares a creation")
        h.syncReply = function() return { { used = "3", allowed = nil } } end
        assert(chars.Create(h.player) == "42", "no allowance means no limit")
        h.syncReply = function() error("DB_DOWN") end
        assert(select(2, chars.Create(h.player)) == "UNAVAILABLE")
        local stranger = {}
        local got
        chars.Slots(stranger, function(result, code) got = { result, code } end)
        assert(got[1] == nil and got[2] == "IDENTITY_REQUIRED")
    end)
    suite:test("persistence administration validates input and uses the maintenance pool", function()
        local h = harness()
        local admin = h.service.Administration
        h.asyncReply = function(sql, done, a, b, c)
            if sql:find("set_slots_v1", 1, true) then
                assert(a == "acct-9" and b == "3" and c == "console"); return done({ { status = "CHANGED" } })
            elseif sql:find("delete_character_v1", 1, true) then
                assert(a == "12" and b == "console"); return done({ { status = "IN_USE" } })
            elseif sql:find("restore_character_v1", 1, true) then
                return done({ { status = "RESTORED" } })
            end
            assert(sql:find("account_characters_v1", 1, true) and a == "acct-9")
            done({ { character_id = "12", lifecycle = "DELETED", character_version = "4",
                core = '{"name":"Ayaka","surname":"Senju"}', slots = "3" } })
        end
        local got
        admin.SetSlots("acct-9", 3, "console", function(s) got = s end); assert(got == "CHANGED")
        admin.Delete("12", "console", function(s) got = s end); assert(got == "IN_USE")
        admin.Restore("12", "console", function(s) got = s end); assert(got == "RESTORED")
        local list
        admin.AccountCharacters("acct-9", function(l) list = l end)
        assert(list[1].lifecycle == "DELETED" and list[1].core.name == "Ayaka" and list[1].slots == 3)
        local before = #h.calls
        for _, bad in ipairs({ { "acct-9", 4 }, { "acct-9", 0 }, { "", 2 }, { "a\nb", 2 } }) do
            admin.SetSlots(bad[1], bad[2], "console", function(s) got = s end); assert(got == "REJECTED")
        end
        admin.Delete("x1", "console", function(s) got = s end); assert(got == "REJECTED")
        admin.Delete("12", "bad ref", function(s) got = s end); assert(got == "REJECTED")
        admin.Restore("-3", "console", function(s) got = s end); assert(got == "REJECTED")
        assert(#h.calls == before, "invalid input never reaches SQL")
        h.asyncReply = function(_, done) done(nil, "DB_DOWN") end
        admin.Delete("12", "console", function(s) got = s end); assert(got == "UNAVAILABLE")
    end)
    suite:test("persistence characters require an admitted player", function()
        local h = harness()
        local chars = h.service.Characters
        local stranger = {}
        local listed, code
        chars.List(stranger, function(list, reason) listed, code = list, reason end)
        assert(listed == nil and code == "IDENTITY_REQUIRED")
        assert(select(2, chars.Create(stranger)) == "IDENTITY_REQUIRED")
        assert(select(2, chars.Enter(stranger, "42")) == "IDENTITY_REQUIRED")
        local saved
        chars.Save(stranger, {}, function(outcome) saved = outcome end)
        assert(saved.code == "NOT_ENTERED")
    end)
    suite:test("persistence close releases lifecycle, ownership and pools once", function()
        local h = harness()
        assert(h.service.EndSession("s1") and h.ended == "s1")
        assert(h.service.Close() and h.lifecycleClosed and h.ownerClosed and h.closed == 3)
        assert(select(2, h.service.Close()) == "ALREADY_CLOSED")
    end)
end
