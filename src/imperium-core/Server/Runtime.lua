-- SPDX-License-Identifier: MPL-2.0
-- One-shot bootstrap per package lifetime; retired handles never revive.
local Runtime = {}
local config_errors = { CONFIG_MISSING=true, CONFIG_READ_FAILED=true,
    CONFIG_JSON_INVALID=true, CONFIG_FIELDS_INVALID=true, CONFIG_SCHEMA_INVALID=true,
    CONFIG_PROFILE_INVALID=true, CONFIG_LOGGING_INVALID=true, CONFIG_PERSISTENCE_INVALID=true }
function Runtime.CanTransition(from, to)
    return from == "BOOTING" and (to == "RUNNING" or to == "FAILED")
end
function Runtime.new(deps)
    local state, started, alive = "BOOTING", false, true
    local config, level, diagnostic
    local function transition(to)
        if not Runtime.CanTransition(state, to) then return false, "INVALID_TRANSITION" end
        state = to
        return true
    end
    local methods = {
        GetSessions = function()
            if not alive or state ~= "RUNNING" or not deps.getSessions then return nil, "SESSION_UNAVAILABLE" end
            return deps.getSessions()
        end,
        GetState = function()
            if not alive then return nil, "RUNTIME_UNAVAILABLE" end
            return state
        end,
        GetPersistenceState = function()
            if not alive or state ~= "RUNNING" or not deps.getPersistenceState then return "NOT_CONFIGURED" end
            local ok, value = pcall(deps.getPersistenceState)
            return ok and (value == "READY" or value == "UNAVAILABLE") and value or "NOT_CONFIGURED"
        end,
        -- OPEN only while running with READY persistence and a working registration gate.
        GetAdmission = function()
            if not alive or state ~= "RUNNING" or not deps.getAdmission then return "CLOSED" end
            local ok, value = pcall(deps.getAdmission)
            return ok and value == "OPEN" and "OPEN" or "CLOSED"
        end,
        -- Character API for gameplay modules; nil unless persistence is READY.
        GetCharacters = function()
            if not alive or state ~= "RUNNING" or not deps.getCharacters then return nil, "PERSISTENCE_UNAVAILABLE" end
            local ok, value = pcall(deps.getCharacters)
            if ok and type(value) == "table" then return value end
            return nil, "PERSISTENCE_UNAVAILABLE"
        end,
        GetConfig = function()
            if not alive or state ~= "RUNNING" then return nil, "CONFIG_UNAVAILABLE" end
            return config.GetSnapshot()
        end,
        GetLogger = function(component)
            if not alive or state ~= "RUNNING" then return nil, "SERVICE_NOT_READY" end
            local ok, log, err = pcall(deps.createLogger, component, level)
            if not ok then return nil, "LOGGER_UNAVAILABLE" end
            if not alive then return nil, "SERVICE_NOT_READY" end
            if not log then return nil, err end
            local guarded = {}
            for _, name in ipairs({"Info", "Debug", "Warn", "Error"}) do
                local sink = log[name]
                guarded[name] = function(...)
                    if not alive then return false, "SERVICE_NOT_READY" end
                    return sink(...)
                end
            end
            return guarded
        end,
    }
    -- Empty proxy: existing methods cannot bypass __newindex.
    local facade = setmetatable({}, {
        __index = methods,
        __newindex = function() error("IMPERIUM facade is read-only", 2) end,
        __metatable = "IMPERIUM facade (read-only)",
        __pairs = function()
            return function(_, previous) return next(methods, previous) end, nil, nil
        end,
    })
    local runtime = {}
    function runtime.GetFacade() return facade end
    function runtime.Unload()
        if not alive then return false, "ALREADY_UNLOADED" end
        alive = false -- invalidate cached facade, methods and Logger closures first
        if deps.closeSessions then pcall(deps.closeSessions) end
        config, level, diagnostic = nil, nil, nil
        return true
    end
    function runtime.Start()
        if not alive then return false, "RUNTIME_UNAVAILABLE" end
        if started then return false, "ALREADY_STARTED" end
        started = true -- set before invoking dependencies, including reentrant calls
        local stage = "LOGGER_PREPARE_FAILED"
        local safe_code
        local ok = pcall(function()
            diagnostic = assert(deps.createLogger("Core", "DEBUG"))
            if not alive then error("runtime unloaded") end
            assert(diagnostic.Info("state=BOOTING"))
            stage = "CONFIG_PREPARE_FAILED"
            local candidate, code = deps.loadConfig()
            if not alive then error("runtime unloaded") end
            if not candidate then
                safe_code = config_errors[code] and code or "CONFIG_PREPARE_FAILED"
                error("config rejected")
            end
            local snapshot = candidate.GetSnapshot()
            if not alive then error("runtime unloaded") end
            stage = "SERVICE_PREPARE_FAILED"
            local prepared = assert(deps.createLogger("Core", snapshot.logging.level))
            assert(prepared.Info("bootstrap services prepared"))
            -- Publish services only after all required preparation succeeded.
            if not alive then error("runtime unloaded") end
            config, level = candidate, snapshot.logging.level
            assert(transition("RUNNING"))
            -- Final reporting is best effort, not a second state transition.
            pcall(prepared.Info, "state=RUNNING", {
                admission="CLOSED", persistence="NOT_CONFIGURED" })
        end)
        if not ok then
            if not alive then return false, "RUNTIME_UNAVAILABLE" end
            config, level = nil, nil
            assert(transition("FAILED"))
            local code = safe_code or stage
            if diagnostic then pcall(function()
                diagnostic.Error("bootstrap failed", { code=code, state="FAILED", admission="CLOSED" })
            end) end
            return false, code
        end
        return true
    end
    return runtime
end
return Runtime