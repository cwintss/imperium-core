-- SPDX-License-Identifier: MPL-2.0
assert(IMPERIUM == nil, "IMPERIUM export name is already in use")
local Session = Package.Require("Session.lua")
local sessions,identities
local modules, onModulePackageUnload
local PlayerIdentity=Package.Require("PlayerIdentity.lua")
local Logger = Package.Require("Logger.lua")
local Config = Package.Require("Config.lua")
local Runtime = Package.Require("Runtime.lua")
-- M7: present only when config schema 2 enables persistence.
local persistence, admission
local runtime = Runtime.new({
    getPersistenceState = function() return persistence and persistence.State end,
    getAdmission = function()
        return persistence and persistence.State == "READY" and admission and "OPEN" or "CLOSED"
    end,
    getCharacters = function()
        return persistence and persistence.State == "READY" and persistence.Characters or nil
    end,
    getSessions = function() return sessions.View end,
    closeSessions = function() sessions.Unload() end,
    createLogger = function(component, minimum)
        return Logger.new(Console, component, minimum)
    end,
    loadConfig = function()
        return Config.Load({ exists=function(path) return File.Exists(path) end,
            open=function(path) return File(path) end },
            "Packages/" .. Package.GetName() .. "/Server/config.json")
    end,
})

local facade = runtime.GetFacade()
local sessionEpoch=Session.ReserveEpoch(Server)
sessions = Session.new(function() return facade.GetState() == "RUNNING" end, function(code)
    local log = facade.GetLogger("Session")
    if log then log.Info(code) end
end, sessionEpoch)
Package.Subscribe("Unload", function()
    if modules and not modules.Close() then Console.Error("[IMPERIUM][Modules] CLEANUP_FAILED") end
    if onModulePackageUnload then
        local ok, result = pcall(Server.Unsubscribe,"PackageUnload",onModulePackageUnload)
        if not ok or result==false then Console.Error("[IMPERIUM][Modules] LISTENER_CLEANUP_FAILED") end
    end
    if persistence and persistence.Close then
        local ok, closed = pcall(persistence.Close)
        if not ok or closed == false then Console.Error("[IMPERIUM][Persistence] CLOSE_RECOVERY_REQUIRED") end
    end
    if admission then admission.Close() end
    if identities then identities.Close()end
    runtime.Unload()
    -- Preserve an export replaced by somebody else; clear only our own facade.
    if IMPERIUM == facade then Package.Export("IMPERIUM", nil) end
end)
Package.Export("IMPERIUM", facade)
local started, code = runtime.Start()
if not started and code == "LOGGER_PREPARE_FAILED" then
    -- Logger itself may be unavailable: fixed-code native diagnostic only.
    pcall(Console.Error, "%s", "[IMPERIUM][ERROR][Bootstrap] code=LOGGER_PREPARE_FAILED")
end
if started then
    Session.Bind(sessions, Server, Player)
    identities=PlayerIdentity.Bind(sessions,Server,Player,{getRuntimeState=facade.GetState,
        getGeneration=function()return "E"..sessionEpoch end,
        report=function(code)local log=facade.GetLogger("Identity");if log then log.Info(code)end end,
        onIdentityRevoked=function(session)
            if admission then admission.Forget(session) end
            if persistence and persistence.EndSession then pcall(persistence.EndSession,session) end
        end})
    Console.Log("[SESSION-BIND] PASS five event subscriptions")
    local snapshot = facade.GetConfig()
    local settings = snapshot and snapshot.persistence
    if settings and settings.enabled == true then
        local Json = Package.Require("Json.lua")
        local CharacterDocument = Package.Require("CharacterDocument.lua")
        local Admission = Package.Require("Admission.lua")
        local Persistence = Package.Require("Persistence.lua")
        local function report(component)
            return function(code) local log=facade.GetLogger(component); if log then log.Info(code) end end
        end
        local function schedule(fn, ms) return Timer.SetTimeout(fn, ms) end
        local function cancel(timer) Timer.ClearTimeout(timer) end
        local function newOperationId()
            local function hex(n) return string.format("%0" .. n .. "x", math.random(0, 16 ^ n - 1)) end
            return string.format("%s%s-%s-4%s-%x%s-%s%s%s", hex(4), hex(4), hex(4), hex(3),
                math.random(8, 11), hex(3), hex(4), hex(4), hex(4))
        end
        admission = Admission.new({identity=identities, player=Player, schedule=schedule, cancel=cancel,
            report=report("Admission"), timeoutMs=10000,
            conflictOf=sessions.ConflictOf,
            audit=function(message, fields)
                local log=facade.GetLogger("Admission"); if log then log.Warn(message, fields) end
            end,
            check=function(subject, done)
                if persistence and persistence.CheckRegistration then
                    return persistence.CheckRegistration(subject, done)
                end
                done("UNAVAILABLE")
            end})
        persistence = Persistence.Start({settings=settings, require=Package.Require,
            openDatabase=function(info, pool)
                local ok, handle = pcall(Database, DatabaseEngine.PostgreSQL, info, pool)
                if ok then return handle end
            end,
            identity=admission, sessions=sessions.View, schedule=schedule, cancel=cancel,
            getRuntimeState=facade.GetState, getGeneration=function()return "E"..sessionEpoch end,
            document=CharacterDocument.new({json=Json, modules={}}), json=Json,
            newOperationId=newOperationId, report=report("Persistence")})
        Console.Log("[IMPERIUM][Persistence] state=" .. tostring(persistence.State)
            .. " admission=" .. tostring(facade.GetAdmission()))
        if persistence.State == "READY" and persistence.Registration then
            -- Trusted server console only; every decision is audited in SQL with reference "console".
            local function registration()
                return persistence and persistence.State == "READY" and persistence.Registration or nil
            end
            Console.RegisterCommand("imperium_register", function(target)
                local reg = registration()
                if not reg then return Console.Warn("[IMPERIUM][Registration] Persistence hazir degil") end
                reg.Approve(target, "console", function(status)
                    Console.Log("[IMPERIUM][Registration] onay " .. tostring(target) .. " -> " .. tostring(status))
                end)
            end, "oyuncu kaydini onaylar (kayit kodu veya hesap)", { "kod_veya_hesap" })
            Console.RegisterCommand("imperium_unregister", function(target)
                local reg = registration()
                if not reg then return Console.Warn("[IMPERIUM][Registration] Persistence hazir degil") end
                reg.Revoke(target, "console", function(status)
                    Console.Log("[IMPERIUM][Registration] iptal " .. tostring(target) .. " -> " .. tostring(status))
                end)
            end, "oyuncu kaydini iptal eder (hesap)", { "hesap" })
            Console.RegisterCommand("imperium_pending", function()
                local reg = registration()
                if not reg then return Console.Warn("[IMPERIUM][Registration] Persistence hazir degil") end
                reg.Pending(function(list)
                    if not list then return Console.Warn("[IMPERIUM][Registration] liste alinamadi") end
                    Console.Log("[IMPERIUM][Registration] bekleyen kayit: " .. #list)
                    for _, item in ipairs(list) do
                        Console.Log("  kod=" .. tostring(item.code) .. " hesap=" .. tostring(item.subject))
                    end
                end)
            end, "bekleyen kayitlari listeler", {})
        end
        if persistence.State == "READY" and persistence.Recovery then
            -- M7-B: close runtimes left by a crashed server (liveness proof), then report what
            -- still needs an operator. Our own runtime holds its liveness lock and is never touched.
            local function recovery()
                return persistence and persistence.State == "READY" and persistence.Recovery or nil
            end
            local function summarize(prefix)
                local rec = recovery()
                if not rec then return end
                rec.Summary(function(summary)
                    if not summary then return Console.Warn("[IMPERIUM][Recovery] ozet alinamadi") end
                    local line = string.format("[IMPERIUM][Recovery] %s active=%d unknown=%d dirty=%d", prefix,
                        summary.activeRuntimes or -1, summary.unknownPending or -1, summary.dirtyWriters or -1)
                    if (summary.unknownPending or 0) > 0 or (summary.dirtyWriters or 0) > 0 then
                        Console.Warn(line .. " -> imperium_recovery ile incele")
                    else
                        Console.Log(line)
                    end
                end)
            end
            persistence.Recovery.Sweep("startup", function(counts, why)
                if not counts then return Console.Warn("[IMPERIUM][Recovery] sweep basarisiz " .. tostring(why)) end
                local parts = {}
                for outcome, count in pairs(counts) do parts[#parts + 1] = outcome .. "=" .. count end
                table.sort(parts)
                Console.Log("[IMPERIUM][Recovery] sweep " .. (#parts > 0 and table.concat(parts, " ") or "none"))
                summarize("startup")
            end)
            Console.RegisterCommand("imperium_recovery", function()
                local rec = recovery()
                if not rec then return Console.Warn("[IMPERIUM][Recovery] Persistence hazir degil") end
                summarize("durum")
                rec.Status(function(list)
                    if not list then return Console.Warn("[IMPERIUM][Recovery] liste alinamadi") end
                    for _, item in ipairs(list) do
                        Console.Log(string.format("  op=%s karakter=%s writer=%s receipt=%s origin=%s", item.operationId,
                            item.characterId, item.writer, item.receipt, item.origin))
                    end
                end)
            end, "kurtarma bekleyen kayitlari listeler", {})
            Console.RegisterCommand("imperium_settle", function(operation)
                local rec = recovery()
                if not rec then return Console.Warn("[IMPERIUM][Recovery] Persistence hazir degil") end
                rec.Settle(operation, "console", function(status, result)
                    Console.Log("[IMPERIUM][Recovery] settle " .. tostring(operation) .. " -> " .. tostring(status)
                        .. " " .. tostring(result))
                end)
            end, "tek bir bekleyen SAVE'i kapatir (receipt varsa resolve, yoksa abort)", { "operation_id" })
        end
        if persistence.State == "READY" and persistence.Administration then
            -- Character administration (0027): slots 1-3, soft delete and restore. Audited in SQL.
            local function administration()
                return persistence and persistence.State == "READY" and persistence.Administration or nil
            end
            local function command(name, description, parameters, run)
                Console.RegisterCommand(name, function(...)
                    local adm = administration()
                    if not adm then return Console.Warn("[IMPERIUM][Characters] Persistence hazir degil") end
                    run(adm, ...)
                end, description, parameters)
            end
            command("imperium_slots", "hesabin karakter hakkini ayarlar (1-3)", { "hesap", "adet" }, function(adm, subject, count)
                adm.SetSlots(subject, count, "console", function(status)
                    Console.Log("[IMPERIUM][Characters] slot " .. tostring(subject) .. " " .. tostring(count) .. " -> " .. tostring(status))
                end)
            end)
            command("imperium_character_delete", "karakteri siler (geri alinabilir)", { "karakter_id" }, function(adm, id)
                adm.Delete(id, "console", function(status)
                    Console.Log("[IMPERIUM][Characters] sil " .. tostring(id) .. " -> " .. tostring(status))
                end)
            end)
            command("imperium_character_restore", "silinmis karakteri geri getirir", { "karakter_id" }, function(adm, id)
                adm.Restore(id, "console", function(status)
                    Console.Log("[IMPERIUM][Characters] geri getir " .. tostring(id) .. " -> " .. tostring(status))
                end)
            end)
            command("imperium_characters", "hesabin karakterlerini listeler", { "hesap" }, function(adm, subject)
                adm.AccountCharacters(subject, function(list)
                    if not list then return Console.Warn("[IMPERIUM][Characters] liste alinamadi") end
                    Console.Log("[IMPERIUM][Characters] " .. tostring(subject) .. ": " .. #list .. " karakter, hak="
                        .. tostring(list[1] and list[1].slots or "varsayilan"))
                    for _, c in ipairs(list) do
                        Console.Log(string.format("  id=%s durum=%s ad=%s %s", c.characterId, c.lifecycle,
                            tostring(c.core.name or "-"), tostring(c.core.surname or "")))
                    end
                end)
            end)
        end
    end
    local catalog = Package.Require("ModuleCatalog.lua")
    if next(catalog) then
        local Host = Package.Require("ModuleHost.lua")
        modules = Host.new(catalog, {runtime=facade, timers=Timer, packageLoaded=Server.IsPackageLoaded,
            gateway={events=Events, players=Player, nowMs=Server.GetTime,
                resolveSender=admission and admission.ResolveRemoteSender or identities.ResolveRemoteSender,
                audit=function(code) local log=facade.GetLogger("Modules"); if log then log.Warn(code) end end}})
        onModulePackageUnload = function(name)
            for id, entry in pairs(catalog) do
                if entry.package == name and not modules.Stop(id) then
                    Console.Error("[IMPERIUM][Modules] CLEANUP_FAILED")
                end
            end
        end
        local ok, listener = pcall(Server.Subscribe,"PackageUnload",onModulePackageUnload)
        if not ok or listener ~= onModulePackageUnload then
            modules.Close()
            Console.Error("[IMPERIUM][Modules] PACKAGE_OBSERVER_UNAVAILABLE")
        elseif not modules.Start() then
            Console.Warn("[IMPERIUM][Modules] MODULE_UNAVAILABLE")
        end
    end
end
