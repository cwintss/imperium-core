-- SPDX-License-Identifier: MPL-2.0
local dir = arg[0]:match("^(.*[/\\])") or "./"
local Admission = assert(loadfile(dir .. "../src/imperium-core/Server/Admission.lua"))()

local function harness(opts)
    opts = opts or {}
    local h = { handlers = {}, kicks = {}, timers = {}, checks = {}, reports = {} }
    h.player = {
        Subscribe = function(name, fn) h.handlers[name] = h.handlers[name] or {}; table.insert(h.handlers[name], fn) end,
        Unsubscribe = function(name, fn)
            for i, f in ipairs(h.handlers[name] or {}) do if f == fn then table.remove(h.handlers[name], i) end end
        end,
    }
    function h.emit(name, p) for _, fn in ipairs(h.handlers[name] or {}) do fn(p) end end
    h.ready = {}   -- Player -> binding
    h.identity = {
        ResolveRemoteSender = function(p) return h.ready[p] end,
        ResolveTrustedBinding = function(sessionId)
            for _, b in pairs(h.ready) do if b.sessionId == sessionId then return b end end
        end,
    }
    function h.newPlayer(account, session)
        local p = { account = account, ip = "203.0.113.7" }
        function p:Kick(reason) h.kicks[#h.kicks + 1] = { player = self, reason = reason } end
        function p:GetIP() return self.ip end
        if session then h.ready[p] = { engineAccountId = account, sessionId = session, holderId = "h", generation = "g" } end
        return p
    end
    h.admission = Admission.new({
        identity = h.identity, player = h.player, timeoutMs = 10000,
        check = opts.check or function(subject, done) h.checks[#h.checks + 1] = { subject = subject, done = done } end,
        schedule = function(fn, ms) local t = { fn = fn, ms = ms }; h.timers[#h.timers + 1] = t; return t end,
        cancel = function(t) t.cancelled = true end,
        report = function(code) h.reports[#h.reports + 1] = code end,
        conflictOf = function(p) return h.conflicts and h.conflicts[p] end,
        audit = function(message, fields) h.audits = h.audits or {}; h.audits[#h.audits + 1] = { message, fields } end,
    })
    function h.fire(ms)
        for _, t in ipairs(h.timers) do if not t.cancelled and not t.fired and t.ms == ms then t.fired = true; t.fn() end end
    end
    return h
end

return function(suite)
    suite:test("admission registered session gains trusted and remote binding", function()
        local h = harness()
        local p = h.newPlayer("acct-1", "s1")
        assert(h.admission.ResolveTrustedBinding("s1") == nil and h.admission.ResolveRemoteSender(p) == nil)
        h.emit("Ready", p)
        assert(#h.checks == 1 and h.checks[1].subject == "acct-1")
        h.checks[1].done("REGISTERED")
        assert(h.admission.ResolveTrustedBinding("s1").sessionId == "s1" and h.admission.ResolveRemoteSender(p))
        assert(h.admission.IsAdmitted("s1") and #h.kicks == 0)
        h.fire(10000)
        assert(#h.kicks == 0, "timeout must be cancelled after a decision")
    end)
    suite:test("admission pending account is kicked with its code and gets no authority", function()
        local h = harness()
        local p = h.newPlayer("acct-2", "s2")
        h.emit("Ready", p)
        h.checks[1].done("PENDING", "3FA9C21B")
        assert(#h.kicks == 1 and h.kicks[1].reason:find("3FA9C21B", 1, true))
        assert(h.admission.ResolveTrustedBinding("s2") == nil and not h.admission.IsAdmitted("s2"))
    end)
    suite:test("admission revoked, invalid code, error and unknown statuses fail closed", function()
        for _, case in ipairs({ { "REVOKED" }, { "PENDING", "bad" }, { "INVALID" }, { "UNAVAILABLE" }, { nil } }) do
            local h = harness()
            local p = h.newPlayer("acct-3", "s3")
            h.emit("Ready", p)
            h.checks[1].done(case[1], case[2])
            assert(#h.kicks == 1 and h.admission.ResolveTrustedBinding("s3") == nil, tostring(case[1]))
        end
    end)
    suite:test("admission check that throws or never answers kicks the player", function()
        local h = harness({ check = function() error("DB_DOWN") end })
        local p = h.newPlayer("acct-4", "s4")
        h.emit("Ready", p)
        assert(#h.kicks == 1 and h.admission.ResolveTrustedBinding("s4") == nil)
        local slow = harness()
        local q = slow.newPlayer("acct-5", "s5")
        slow.emit("Ready", q)
        slow.fire(10000)
        assert(#slow.kicks == 1)
        slow.checks[1].done("REGISTERED")
        assert(slow.admission.ResolveTrustedBinding("s5") == nil, "late reply after timeout must not admit")
    end)
    suite:test("admission late reply after Destroy or identity change does nothing", function()
        local h = harness()
        local p = h.newPlayer("acct-6", "s6")
        h.emit("Ready", p)
        h.emit("Destroy", p)
        h.checks[1].done("REGISTERED")
        assert(h.admission.ResolveTrustedBinding("s6") == nil and #h.kicks == 0)
        local g = harness()
        local q = g.newPlayer("acct-7", "s7")
        g.emit("Ready", q)
        g.ready[q] = { engineAccountId = "acct-other", sessionId = "s7", holderId = "h", generation = "g" }
        g.checks[1].done("REGISTERED")
        assert(g.admission.ResolveTrustedBinding("s7") == nil)
    end)
    suite:test("admission defers once when Session is not ready yet", function()
        local h = harness()
        local p = h.newPlayer("acct-8", nil)
        h.emit("Ready", p)
        assert(#h.checks == 0)
        h.ready[p] = { engineAccountId = "acct-8", sessionId = "s8", holderId = "h", generation = "g" }
        h.fire(50)
        assert(#h.checks == 1)
        h.checks[1].done("REGISTERED")
        assert(h.admission.IsAdmitted("s8"))
    end)
    suite:test("admission duplicate Ready does not query twice and Forget removes authority", function()
        local h = harness()
        local p = h.newPlayer("acct-9", "s9")
        h.emit("Ready", p); h.emit("Ready", p)
        assert(#h.checks == 1)
        h.checks[1].done("REGISTERED")
        h.emit("Ready", p)
        assert(#h.checks == 1, "already admitted session is not queried again")
        h.admission.Forget("s9")
        assert(h.admission.ResolveTrustedBinding("s9") == nil)
    end)
    suite:test("admission Close revokes everything and unsubscribes", function()
        local h = harness()
        local p = h.newPlayer("acct-10", "s10")
        h.emit("Ready", p)
        h.checks[1].done("REGISTERED")
        assert(h.admission.Close())
        assert(h.admission.ResolveTrustedBinding("s10") == nil and h.admission.ResolveRemoteSender(p) == nil)
        assert(#(h.handlers.Ready or {}) == 0 and #(h.handlers.Destroy or {}) == 0 and #(h.handlers.Spawn or {}) == 0)
        assert(select(2, h.admission.Close()) == "ALREADY_CLOSED")
    end)
    suite:test("admission D5 rejects a second login of a playing account and audits it", function()
        local h = harness()
        local first = h.newPlayer("acct-d5", "s-first")
        h.emit("Ready", first)
        h.checks[1].done("REGISTERED")
        local second = h.newPlayer("acct-d5", nil)
        second.ip = "198.51.100.9"
        h.conflicts = { [second] = { kind = "DUPLICATE_ACCOUNT", account = "acct-d5", holder = first } }
        h.emit("Spawn", second)
        h.fire(0)
        assert(#h.kicks == 1 and h.kicks[1].player == second and h.kicks[1].reason:find("ikinci giris", 1, true))
        assert(h.audits[1][1] == "d5_duplicate_login_rejected")
        local f = h.audits[1][2]
        assert(f.account == "acct-d5" and f.ip_new == "198.51.100.9" and f.ip_current == "203.0.113.7" and f.same_ip == false)
        -- The first player keeps its admission and authority; no registration query for the second login.
        assert(h.admission.IsAdmitted("s-first") and h.admission.ResolveRemoteSender(first))
        assert(#h.checks == 1)
        -- Ready after the kick neither re-audits nor kicks twice.
        h.emit("Ready", second)
        assert(#h.kicks == 1 and #h.audits == 1 and #h.checks == 1)
    end)
    suite:test("admission D5 same IP is recorded, reload conflicts are never kicked", function()
        local h = harness()
        local first = h.newPlayer("acct-ip", "s-ip")
        local again = h.newPlayer("acct-ip", nil)
        local adopted = h.newPlayer("acct-reload", nil)
        h.conflicts = { [again] = { kind = "DUPLICATE_ACCOUNT", account = "acct-ip", holder = first },
            [adopted] = { kind = "UNPROVEN" } }
        h.emit("Ready", again)
        assert(#h.kicks == 1 and h.audits[1][2].same_ip == true)
        h.emit("Spawn", adopted); h.fire(0); h.emit("Ready", adopted)
        assert(#h.kicks == 1, "unproven (reload) conflicts are left without authority, not kicked")
        local broken = harness()
        local p = broken.newPlayer("acct-x", nil)
        function p:GetIP() error("no ip") end
        broken.conflicts = { [p] = { kind = "DUPLICATE_ACCOUNT", account = "acct-x" } }
        broken.emit("Ready", p)
        assert(#broken.kicks == 1 and broken.audits[1][2].ip_new == "unknown" and broken.audits[1][2].same_ip == false)
    end)
end
