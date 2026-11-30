-- SPDX-License-Identifier: MPL-2.0
-- Production persistence composition. Builds the proven writer,
-- ownership, lifecycle and save path from configuration and exposes a small Characters API.
-- Every character call is resolved through the registration-gated identity (Admission).
local Persistence = {}

local KEEPALIVE = " keepalives=1 keepalives_idle=60 keepalives_interval=10 keepalives_count=6"
local LIST = "SELECT * FROM imperium_ownership.list_v2(CAST(:0 AS text))"
local SLOTS = "SELECT * FROM imperium_ownership.slots_v1(CAST(:0 AS text))"
local CHECK = "SELECT * FROM imperium_admission.check_v1(CAST(:0 AS text))"

local function conninfo(settings, role)
    -- No password here: libpq reads it from the passfile named by PGPASSFILE.
    return string.format("host=%s port=%d dbname=%s user=%s connect_timeout=5%s",
        settings.host, settings.port, settings.database, role, KEEPALIVE)
end

local function plain(value) return type(value) == "table" and getmetatable(value) == nil end

-- deps: settings (config snapshot persistence block), require(name), openDatabase(conninfo, pool),
-- identity (Admission service), sessions (Session view), schedule, cancel, getRuntimeState,
-- getGeneration, document (CharacterDocument), json (Json, display decoding), newOperationId(), report(code)
function Persistence.Start(deps)
    local settings = deps.settings
    if not plain(settings) or settings.enabled ~= true then return { State = "NOT_CONFIGURED" } end
    local Writer = deps.require("AccountWriter.lua")
    local Ownership = deps.require("CharacterOwnership.lua")
    local Lifecycle = deps.require("CharacterLifecycle.lua")
    local Operations = deps.require("CharacterOperations.lua")
    local Bridge = deps.require("PersistenceAuthorization.lua")
    local Adapter = deps.require("PersistenceAdapter.lua")
    local Journal = deps.require("PersistenceJournal.lua")
    local handles = {}
    local function open(role, pool)
        local handle = deps.openDatabase(conninfo(settings, role), pool)
        if handle then handles[#handles + 1] = handle end
        return handle
    end
    local function note(code) if deps.report then pcall(deps.report, code) end end
    local service = { State = "UNAVAILABLE" }
    local readDb, gateDb
    local writer = Writer.new({
        resolveIdentity = deps.identity.ResolveTrustedBinding,
        connect = function() return open(settings.roles.write, settings.pool.write) end,
        connectLiveness = function() return open(settings.roles.write, 1) end,
        document = deps.document,
    })
    local started, code = writer.Start()
    if not started then
        note("persistence_writer_unavailable")
        for _, handle in ipairs(handles) do pcall(function() handle:Close() end) end
        service.Reason = code or "UNKNOWN"
        function service.Close() return true end
        return service
    end
    readDb = open(settings.roles.read, settings.pool.read)
    gateDb = open(settings.roles.write, 2)
    -- Maintenance role: registration decisions and recovery (RECON_APP functions only).
    local reconDb = open(settings.roles.recon, 1)
    local owner = Ownership.new({ resolveIdentity = deps.identity.ResolveTrustedBinding,
        connect = function() return readDb end, validateActivation = writer.ValidateActivation,
        schedule = deps.schedule, cancel = deps.cancel })
    local lifecycle = Lifecycle.new(writer, deps.identity.ResolveTrustedBinding, function(session, character, current)
        return Operations.OpenSave(Bridge, Adapter, Journal, writer, owner, { isCurrent = current,
            document = deps.document, getRuntimeState = deps.getRuntimeState, getGeneration = deps.getGeneration,
            getSession = deps.sessions.Get, schedule = deps.schedule, cancel = deps.cancel }, session, character)
    end)
    service.State = "READY"
    service.Lifecycle = lifecycle

    -- Registration lookup for Admission; never used for authority on its own.
    function service.CheckRegistration(subject, done)
        if not gateDb then return done("UNAVAILABLE") end
        gateDb:SelectAsync(CHECK, function(rows, err)
            local row = not err and type(rows) == "table" and rows[1]
            if type(row) ~= "table" then return done("UNAVAILABLE") end
            done(row.status, row.code)
        end, subject)
    end

    -- Operator registration decisions from the trusted server console. Audited in SQL.
    local registration = {}
    local function decide(target, action, reference, done)
        if not reconDb then return done("UNAVAILABLE") end
        if type(target) ~= "string" or #target == 0 or #target > 256 or target:find("%c") then return done("REJECTED") end
        reconDb:SelectAsync("SELECT imperium_admission.decide_v1(CAST(:0 AS text),CAST(:1 AS text),CAST(:2 AS text)) AS status",
            function(rows, err)
                local row = not err and type(rows) == "table" and rows[1]
                done(type(row) == "table" and row.status or "UNAVAILABLE")
            end, target, action, reference)
    end
    function registration.Approve(target, reference, done) decide(target, "APPROVE", reference, done) end
    function registration.Revoke(target, reference, done) decide(target, "REVOKE", reference, done) end
    function registration.Pending(done)
        if not reconDb then return done(nil, "UNAVAILABLE") end
        reconDb:SelectAsync("SELECT * FROM imperium_admission.pending_v1()", function(rows, err)
            if err or type(rows) ~= "table" then return done(nil, "UNAVAILABLE") end
            local list = {}
            for index, row in ipairs(rows) do list[index] = { code = row.code, subject = row.subject, lastSeen = row.last_seen_at } end
            done(list)
        end)
    end
    service.Registration = registration

    -- M7-B recovery (0023, RECON_APP). Sweep only closes runtimes whose liveness lock is free,
    -- so it never touches this server's own runtime; settle keeps every SQL safety check.
    local recovery = {}
    local function rowsOf(sql, done, ...)
        if not reconDb then return done(nil, "UNAVAILABLE") end
        reconDb:SelectAsync(sql, function(rows, err)
            if err or type(rows) ~= "table" then return done(nil, "UNAVAILABLE") end
            done(rows)
        end, ...)
    end
    local function reference(value) return type(value) == "string" and value:match("^[%w_-]+$") and #value <= 64 end
    function recovery.Sweep(ref, done)
        if not reference(ref) then return done(nil, "REJECTED") end
        rowsOf("SELECT * FROM imperium_reconciliation.sweep_lost_runtimes_v1(CAST(:0 AS text))", function(rows, why)
            if not rows then return done(nil, why) end
            local counts = {}
            for _, row in ipairs(rows) do counts[row.outcome] = (counts[row.outcome] or 0) + 1 end
            done(counts)
        end, ref)
    end
    function recovery.Summary(done)
        rowsOf("SELECT * FROM imperium_reconciliation.recovery_summary_v1()", function(rows, why)
            local row = rows and rows[1]
            if type(row) ~= "table" then return done(nil, why or "UNAVAILABLE") end
            done({ activeRuntimes = tonumber(row.active_runtimes), unknownPending = tonumber(row.unknown_pending),
                dirtyWriters = tonumber(row.dirty_writers) })
        end)
    end
    function recovery.Status(done)
        rowsOf("SELECT * FROM imperium_reconciliation.recovery_status_v1()", function(rows, why)
            if not rows then return done(nil, why) end
            local list = {}
            for index, row in ipairs(rows) do
                list[index] = { operationId = row.operation_id, characterId = row.character_id,
                    writer = row.writer_state, receipt = row.receipt, origin = row.origin }
            end
            done(list)
        end)
    end
    function recovery.Settle(operationId, ref, done)
        if type(operationId) ~= "string" or not operationId:match("^%x+%-%x+%-%x+%-%x+%-%x+$") or #operationId ~= 36
            or not reference(ref) then
            return done("REJECTED", "INVALID")
        end
        rowsOf("SELECT * FROM imperium_reconciliation.settle_v1(CAST(:0 AS text),CAST(:1 AS text))", function(rows, why)
            local row = rows and rows[1]
            if type(row) ~= "table" then return done("UNAVAILABLE", why or "UNAVAILABLE") end
            done(row.status, row.code)
        end, operationId, ref)
    end
    service.Recovery = recovery

    -- Administrator character management (0027, RECON_APP, trusted console only). Audited in SQL.
    local administration = {}
    local function statusOf(sql, done, ...)
        if not reconDb then return done("UNAVAILABLE") end
        reconDb:SelectAsync(sql, function(rows, err)
            local row = not err and type(rows) == "table" and rows[1]
            if type(row) ~= "table" then return done("UNAVAILABLE") end
            done(type(row.status) == "string" and row.status or "UNAVAILABLE")
        end, ...)
    end
    local function subjectOk(value) return type(value) == "string" and #value > 0 and #value <= 256 and not value:find("%c") end
    local function idOk(value) return type(value) == "string" and value:match("^[1-9]%d*$") and #value <= 18 end
    function administration.SetSlots(subject, slots, ref, done)
        local count = math.tointeger(tonumber(slots))
        if not subjectOk(subject) or not count or count < 1 or count > 3 or not reference(ref) then return done("REJECTED") end
        statusOf("SELECT imperium_admission.set_slots_v1(CAST(:0 AS text),CAST(:1 AS integer),CAST(:2 AS text)) AS status",
            done, subject, tostring(count), ref)
    end
    function administration.Delete(characterId, ref, done)
        if not idOk(characterId) or not reference(ref) then return done("REJECTED") end
        statusOf("SELECT imperium_admission.delete_character_v1(CAST(:0 AS bigint),CAST(:1 AS text)) AS status",
            done, characterId, ref)
    end
    function administration.Restore(characterId, ref, done)
        if not idOk(characterId) or not reference(ref) then return done("REJECTED") end
        statusOf("SELECT imperium_admission.restore_character_v1(CAST(:0 AS bigint),CAST(:1 AS text)) AS status",
            done, characterId, ref)
    end
    function administration.AccountCharacters(subject, done)
        if not subjectOk(subject) then return done(nil, "REJECTED") end
        rowsOf("SELECT * FROM imperium_admission.account_characters_v1(CAST(:0 AS text))", function(rows, why)
            if not rows then return done(nil, why) end
            local list = {}
            for index, row in ipairs(rows) do
                local core = {}
                if deps.json and type(row.core) == "string" then
                    local ok, decoded = pcall(deps.json.Decode, row.core)
                    if ok and plain(decoded) then core = decoded end
                end
                list[index] = { characterId = row.character_id, lifecycle = row.lifecycle, version = row.character_version,
                    core = core, slots = math.tointeger(tonumber(row.slots)) }
            end
            done(list)
        end, subject)
    end
    service.Administration = administration

    local entered = {}  -- sessionId -> { character, version, value }
    local function sessionOf(player)
        local ok, binding = pcall(deps.identity.ResolveRemoteSender, player)
        if ok and plain(binding) and type(binding.sessionId) == "string" then return binding end
    end
    local characters = {}
    function characters.List(player, done)
        local binding = sessionOf(player)
        if not binding or not readDb then return done(nil, "IDENTITY_REQUIRED") end
        readDb:SelectAsync(LIST, function(rows, err)
            if err or type(rows) ~= "table" then return done(nil, "UNAVAILABLE") end
            local list = {}
            for index, row in ipairs(rows) do
                -- The identity block (document.core) is display data only; authority stays in SQL.
                local core = {}
                if deps.json and type(row.core) == "string" and #row.core <= 65536 then
                    local ok, decoded = pcall(deps.json.Decode, row.core)
                    if ok and plain(decoded) then core = decoded end
                end
                list[index] = { characterId = row.character_id, version = row.character_version, core = core }
            end
            done(list)
        end, binding.engineAccountId)
    end
    -- Used and allowed character slots (0027). allowed = nil means no limit (LAB policy).
    function characters.Slots(player, done)
        local binding = sessionOf(player)
        if not binding or not readDb then return done(nil, "IDENTITY_REQUIRED") end
        readDb:SelectAsync(SLOTS, function(rows, err)
            local row = not err and type(rows) == "table" and rows[1]
            if type(row) ~= "table" then return done(nil, "UNAVAILABLE") end
            done({ used = math.tointeger(tonumber(row.used)) or 0, allowed = math.tointeger(tonumber(row.allowed)) })
        end, binding.engineAccountId)
    end
    function characters.Create(player)
        local binding = sessionOf(player)
        if not binding then return nil, "IDENTITY_REQUIRED" end
        local session = binding.sessionId
        -- Slot pre-check (0027): the SQL trigger is the real guard; this avoids leaving a
        -- prepared creation intent behind when the account is already full.
        if readDb then
            local ok, rows = pcall(function() return readDb:Select(SLOTS, binding.engineAccountId) end)
            local row = ok and type(rows) == "table" and rows[1]
            if type(row) ~= "table" then return nil, "UNAVAILABLE" end
            local used, allowed = tonumber(row.used), tonumber(row.allowed)
            if allowed and used and used >= allowed then return nil, "SLOTS_FULL" end
        end
        if not writer.MapAccount(session) then return nil, "UNKNOWN" end
        local intent, err = writer.PrepareCharacterCreation(session, { schema = 1, value = 0 })
        if not intent then return nil, err end
        local created
        created, err = writer.CreateCharacter(session, intent.operationId)
        if not created then return nil, err end
        writer.AcknowledgeCharacterCreation(session, intent.operationId)
        return created.characterId
    end
    function characters.Enter(player, characterId)
        local binding = sessionOf(player)
        if not binding then return nil, "IDENTITY_REQUIRED" end
        local session = binding.sessionId
        local selected, err = lifecycle.Select(session, characterId)
        if not selected then return nil, err end
        local active
        active, err = lifecycle.Activate(session)
        if not active then return nil, err end
        local payload = active.payload or {}
        entered[session] = { character = characterId, version = active.version, value = payload.value or 0 }
        return { characterId = characterId, version = active.version, document = payload.document }
    end
    function characters.Save(player, document, done)
        local binding = sessionOf(player)
        local state = binding and entered[binding.sessionId]
        if not state then return done({ status = "REJECTED", code = "NOT_ENTERED" }) end
        if state.saving then return done({ status = "REJECTED", code = "SAVE_IN_PROGRESS" }) end
        local operationId = deps.newOperationId()
        state.saving = true
        local result = lifecycle.Save(binding.sessionId, { operationId = operationId, characterId = state.character,
            expectedVersion = state.version, payload = { schema = 2, value = state.value, document = document } },
            function(outcome)
                state.saving = false
                if plain(outcome) and outcome.status == "COMMITTED" and entered[binding.sessionId] == state then
                    state.version = tostring(math.tointeger(tonumber(state.version)) + 1)
                end
                done(outcome)
            end)
        -- Immediate rejection: the callback is never invoked by the save path.
        if plain(result) and result.status == "REJECTED" then
            state.saving = false
            done(result)
        end
    end
    function characters.Leave(player)
        local binding = sessionOf(player)
        if not binding then return false, "IDENTITY_REQUIRED" end
        entered[binding.sessionId] = nil
        return lifecycle.Unload(binding.sessionId)
    end
    service.Characters = characters

    function service.EndSession(session)
        entered[session] = nil
        return lifecycle.EndSession(session)
    end
    function service.Close()
        if service.State == "CLOSED" then return false, "ALREADY_CLOSED" end
        service.State = "CLOSED"
        entered = {}
        local ok = lifecycle.Close()
        owner.Close()
        for _, handle in ipairs({ readDb, gateDb, reconDb }) do
            if handle then pcall(function() handle:Close() end) end
        end
        return ok
    end
    return service
end
return Persistence
