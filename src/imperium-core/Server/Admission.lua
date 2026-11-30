-- SPDX-License-Identifier: MPL-2.0
-- Mandatory registration gate. Wraps PlayerIdentity so that no
-- character or remote authority exists for a session until its native account is REGISTERED.
-- Rejection uses the documented targeted Player:Kick after Spawn; there is no PlayerConnect veto.
local Admission = {}
local MESSAGES = {
    PENDING = "Kayit gerekli. Kayit kodun: %s",
    REVOKED = "Kaydin iptal edildi.",
    UNAVAILABLE = "Sunucu su anda oyuncu kabul etmiyor. Daha sonra tekrar dene.",
    DUPLICATE = "Bu hesap su an sunucuda oynuyor. Ayni hesapla ikinci giris yapilamaz.",
}
local function code(value) return type(value) == "string" and value:match("^[0-9A-F]+$") ~= nil and #value == 8 end
function Admission.new(deps)
    -- deps: identity (PlayerIdentity service), player (Player API), check(subject, done(status, code)),
    -- schedule(fn, ms), cancel(timer), report(code), timeoutMs,
    -- conflictOf(player) (Session.ConflictOf), audit(message, fields) (operator log)
    local alive = true
    local admitted = {}   -- sessionId -> engine account admitted for that session
    local inflight = {}   -- Player -> { timer, epoch }
    local subscriptions = {}
    local epoch = 0
    local service = {}
    local function note(value) if deps.report then pcall(deps.report, value) end end
    local function kick(p, reason)
        note("admission_kick")
        pcall(function() p:Kick(reason) end)
    end
    local function settle(p, ticket)
        local entry = inflight[p]
        if not entry or entry.epoch ~= ticket then return false end
        inflight[p] = nil
        if entry.timer and deps.cancel then pcall(deps.cancel, entry.timer) end
        return true
    end
    local function sessionFor(p)
        local ok, binding = pcall(deps.identity.ResolveRemoteSender, p)
        if ok and type(binding) == "table" then return binding end
    end
    -- D5 A (the session ownership policy): the first, identified session stays; a real
    -- second login of the same account is rejected with a targeted Kick and audited. IPs are
    -- logged for the operator only and never decide anything.
    local rejected = setmetatable({}, { __mode = "k" })
    local function ipOf(p)
        local ok, ip = pcall(function() return p:GetIP() end)
        return ok and type(ip) == "string" and #ip <= 64 and ip or "unknown"
    end
    local function rejectDuplicate(p)
        if not alive or rejected[p] or type(deps.conflictOf) ~= "function" then return false end
        local ok, conflict = pcall(deps.conflictOf, p)
        if not ok or type(conflict) ~= "table" or conflict.kind ~= "DUPLICATE_ACCOUNT" then return false end
        rejected[p] = true
        local newIp, currentIp = ipOf(p), conflict.holder and ipOf(conflict.holder) or "unknown"
        note("d5_duplicate_rejected")
        if type(deps.audit) == "function" then
            pcall(deps.audit, "d5_duplicate_login_rejected", { account = tostring(conflict.account),
                ip_new = newIp, ip_current = currentIp, same_ip = newIp ~= "unknown" and newIp == currentIp })
        end
        pcall(function() p:Kick(MESSAGES.DUPLICATE) end)
        return true
    end
    local evaluate
    local function evaluateOrDefer(p, deferred)
        if not alive or inflight[p] then return end
        if rejectDuplicate(p) then return end
        local binding = sessionFor(p)
        if not binding then
            -- Another Ready subscriber (Session) may not have marked the client ready yet.
            if not deferred and deps.schedule then
                pcall(deps.schedule, function() evaluateOrDefer(p, true) end, 50)
            end
            return
        end
        evaluate(p, binding)
    end
    function evaluate(p, binding)
        if admitted[binding.sessionId] == binding.engineAccountId then return end
        epoch = epoch + 1
        local ticket = epoch
        inflight[p] = { epoch = ticket }
        if deps.schedule then
            local ok, timer = pcall(deps.schedule, function()
                if settle(p, ticket) then kick(p, MESSAGES.UNAVAILABLE) end
            end, deps.timeoutMs or 10000)
            if ok and inflight[p] then inflight[p].timer = timer end
        end
        local started = pcall(deps.check, binding.engineAccountId, function(status, issued)
            if not alive or not settle(p, ticket) then return end
            -- Re-resolve: the session must still be the same native account after the reply.
            local latest = sessionFor(p)
            if not latest or latest.sessionId ~= binding.sessionId
                or latest.engineAccountId ~= binding.engineAccountId then return end
            if status == "REGISTERED" then
                admitted[binding.sessionId] = binding.engineAccountId
                note("admission_registered")
            elseif status == "PENDING" and code(issued) then
                kick(p, string.format(MESSAGES.PENDING, issued))
            elseif status == "REVOKED" then
                kick(p, MESSAGES.REVOKED)
            else
                kick(p, MESSAGES.UNAVAILABLE)
            end
        end)
        if not started and settle(p, ticket) then kick(p, MESSAGES.UNAVAILABLE) end
    end
    local function subscribe(name, fn)
        deps.player.Subscribe(name, fn)
        subscriptions[#subscriptions + 1] = { name = name, fn = fn }
    end
    -- Reject a second login as early as Spawn (after Session recorded it), Ready is the fallback.
    subscribe("Spawn", function(p)
        if deps.schedule then pcall(deps.schedule, function() rejectDuplicate(p) end, 0) else rejectDuplicate(p) end
    end)
    subscribe("Ready", function(p) evaluateOrDefer(p, false) end)
    subscribe("Destroy", function(p)
        local entry = inflight[p]
        if entry then settle(p, entry.epoch) end
    end)
    local function current(binding)
        return type(binding) == "table" and admitted[binding.sessionId] == binding.engineAccountId
    end
    -- Same contract as PlayerIdentity.ResolveTrustedBinding, but only for admitted sessions.
    function service.ResolveTrustedBinding(sessionId)
        if not alive then return nil end
        local binding = deps.identity.ResolveTrustedBinding(sessionId)
        if current(binding) then return binding end
        return nil
    end
    function service.ResolveRemoteSender(p)
        if not alive then return nil end
        local binding = sessionFor(p)
        if current(binding) then return binding end
        return nil
    end
    function service.IsAdmitted(sessionId)
        return alive and admitted[sessionId] ~= nil
    end
    -- Called when PlayerIdentity revokes a session.
    function service.Forget(sessionId)
        admitted[sessionId] = nil
    end
    function service.Close()
        if not alive then return false, "ALREADY_CLOSED" end
        alive = false
        for p, entry in pairs(inflight) do
            if entry.timer and deps.cancel then pcall(deps.cancel, entry.timer) end
            inflight[p] = nil
        end
        admitted = {}
        for _, s in ipairs(subscriptions) do
            if type(deps.player.Unsubscribe) == "function" then pcall(deps.player.Unsubscribe, s.name, s.fn) end
        end
        subscriptions = {}
        return true
    end
    return service
end
return Admission
