-- SPDX-License-Identifier: MPL-2.0
-- Private server composition. Each instance owns one package lifetime.
local Schema = Package.Require("RemoteSchema.lua")
local Gateway = Package.Require("RemoteGateway.lua")
local Host = {}

local function sorted(map)
    local keys = {}
    for key in pairs(map) do keys[#keys + 1] = key end
    table.sort(keys)
    return keys
end

local function identifier(s)
    return type(s) == "string" and #s <= 48 and s:match("^[a-z][a-z0-9_]*$")
end

local function names(list)
    assert(Schema.Plain(list), "INVALID_LIST")
    local set, count = {}, 0
    for i, name in pairs(list) do
        assert(math.type(i) == "integer" and i >= 1 and i <= #list and identifier(name) and not set[name], "INVALID_LIST")
        set[name], count = true, count + 1
    end
    assert(count == #list, "INVALID_LIST")
    return set
end

local function fieldsOnly(object, allowed)
    assert(Schema.Plain(object), "INVALID_OBJECT")
    for key in pairs(object) do assert(allowed[key], "UNSUPPORTED_FIELD") end
end

local capabilities = {config=true, log=true, timer=true, remote=true}
local function checkDataFields(node)
    assert(node.kind ~= "entity", "NONPERSISTENT_TYPE")
    for _, child in pairs(node.fields or {}) do checkDataFields(child) end
end

local function compile(id, entry)
    assert(entry.package == nil or (type(entry.package)=="string" and entry.package:match("^[%w_%-]+$")), "INVALID_PACKAGE")
    local d = entry.definition
    fieldsOnly(d, {id=true,version=true,requires_core_api=true,requires_modules=true,optional_modules=true,
        capabilities=true,routes=true,data=true,OnActivate=true,OnStop=true})
    assert(d.id == id and identifier(id), "MODULE_ID_MISMATCH")
    assert(type(d.version) == "string" and d.version:match("^%d+%.%d+%.%d+$"), "INVALID_VERSION")
    assert(d.requires_core_api == 1, "INCOMPATIBLE_API")
    assert(type(d.OnActivate) == "function" and (d.OnStop == nil or type(d.OnStop) == "function"), "INVALID_CALLBACK")
    local required, optional = names(d.requires_modules), names(d.optional_modules)
    for dependency in pairs(optional) do assert(not required[dependency], "AMBIGUOUS_DEPENDENCY") end
    local requested, granted = names(d.capabilities), names(entry.grants)
    for cap in pairs(requested) do assert(capabilities[cap] and granted[cap], "CAPABILITY_DENIED") end

    assert(Schema.Plain(d.routes), "INVALID_ROUTES")
    local routes = {}
    for name, route in pairs(d.routes) do
        fieldsOnly(route, {version=true,fields=true,limit=true,session=true,character=true,handle=true})
        local policy = (entry.policies or {})[name]
        assert(requested.remote and type(name)=="string" and name:match("^Imperium%.[%w_]+%.[%w_]+$") and
            type(policy)=="table" and type(policy.authorize)=="function", "ROUTE_DENIED")
        assert(route.session == "READY" and type(route.character)=="boolean" and route.character == policy.character,
            "ROUTE_POLICY_MISMATCH")
        assert(not route.character or type(policy.characterContext)=="function", "CHARACTER_PROVIDER_REQUIRED")
        assert(type(route.handle)=="function", "INVALID_HANDLER")
        routes[name] = {version=route.version,fields=route.fields,limit=route.limit,
            handle=route.handle,authorize=policy.authorize,characterContext=route.character and policy.characterContext}
    end
    local data
    if d.data then
        fieldsOnly(d.data, {key=true,version=true,required=true,fields=true})
        assert(identifier(d.data.key) and entry.dataKey == d.data.key and type(d.data.required)=="boolean", "DATA_OWNER_DENIED")
        local schema = Schema.Compile(d.data.fields, d.data.version)
        checkDataFields(schema)
        data = {key=d.data.key, required=d.data.required, schema=schema}
    else
        assert(entry.dataKey == nil, "MISSING_DATA_CONTRACT")
    end
    return {id=id, package=entry.package, state="REGISTERED", required=required, optional=optional, caps=requested,
        init=d.OnActivate, stop=d.OnStop, routes=routes, data=data, cleanup={}}
end

function Host.new(catalog, deps)
    local records, claims, dataOwners = {}, {}, {}
    local started, closed, clean = false, false, true
    local host = {}
    local function fail(r, code)
        r.state, r.code = "FAILED", code
        return false
    end
    local function claim(key, r)
        local previous = claims[key]
        if previous then fail(previous,"RESOURCE_CONFLICT"); fail(r,"RESOURCE_CONFLICT")
        else claims[key] = r end
    end
    local ids = sorted(catalog)
    for _, id in ipairs(ids) do
        local entry = catalog[id]
        local ok, r = pcall(compile, id, entry)
        if not ok then
            local code = tostring(r):match("([A-Z][A-Z_]+)$") or "INVALID_MANIFEST"
            r = {id=id, state="FAILED", code=code, required={}, optional={}, cleanup={}}
        end
        records[id] = r
        if entry.dataKey then
            claim("data:"..entry.dataKey, r)
            dataOwners[entry.dataKey] = r
        end
        for name in pairs(r.routes or {}) do claim("route:"..name,r) end
    end

    local function ready(r)
        if closed or r.state ~= "READY" or deps.runtime.GetState() ~= "RUNNING" then return false end
        if r.package and not Schema.AllowsNow(deps.packageLoaded,r.package) then return false end
        return true
    end
    local function dispose(r)
        local ok = true
        for i = #r.cleanup, 1, -1 do
            if not Schema.AllowsNow(r.cleanup[i]) then ok = false end
        end
        r.cleanup = {}
        if r.stop and not Schema.AllowsNow(r.stop) then ok = false end
        if not ok then clean = false end
        return ok
    end

    local function activate(r)
        r.state = "INITIALIZING"
        local ctx = {}
        function ctx.HasOptional(id)
            return (ready(r) or (not closed and r.state == "INITIALIZING")) and r.optional[id] == true
                and records[id] ~= nil and ready(records[id])
        end
        function ctx.Guard(fn)
            assert(type(fn)=="function")
            return function(...)
                if not ready(r) then return false end
                return Schema.AllowsNow(fn,...)
            end
        end
        if r.caps.config then
            ctx.GetConfig = function() if ready(r) then return deps.runtime.GetConfig() end end
        end
        if r.caps.log then
            local logger = assert(deps.runtime.GetLogger(r.id))
            ctx.Info = function(message) return ready(r) and logger.Info(message) end
        end
        if r.caps.timer then
            ctx.Every = function(ms, fn)
                if closed or r.state ~= "INITIALIZING" or math.type(ms)~="integer" or ms<1
                    or #r.cleanup>=32 then return false end
                local timer = deps.timers.SetInterval(ctx.Guard(fn), ms)
                if not timer then return false end
                table.insert(r.cleanup, function() return deps.timers.ClearInterval(timer) ~= false end)
                return true
            end
        end
        if next(r.routes) then
            local gateway = Gateway.new(deps.gateway)
            table.insert(r.cleanup, gateway.Close)
            for _, name in ipairs(sorted(r.routes)) do
                local route = r.routes[name]
                local policy = route.authorize
                local ok = gateway.Register(name,{version=route.version,fields=route.fields,limit=route.limit,
                    authorize=function(binding,args)
                        if not ready(r) then return false end
                        if route.characterContext then
                            local selection = route.characterContext(binding,args)
                            if type(selection)~="string" or #selection==0 or #selection>128 then return false end
                        end
                        return policy(binding,args)
                    end,
                    handle=function(binding,args,withAuthorized)
                        -- The trusted provider identifies one activation, including selection epoch.
                        -- Pin that activation even if the same Session later selects the same character.
                        local selection
                        local function deliver()
                            if route.characterContext then
                                selection = route.characterContext(binding,args)
                                if type(selection)~="string" or #selection==0 or #selection>128 then return false end
                            end
                            local function currentEffect(effect)
                                if type(effect)~="function" then return false end
                                local applied = false
                                local ok = withAuthorized(function(fresh,cleanArgs)
                                    applied = Schema.AllowsNow(function()
                                        if not ready(r) or (route.characterContext and
                                            route.characterContext(fresh,cleanArgs)~=selection) then return false end
                                        return effect(fresh,cleanArgs)
                                    end)
                                end)
                                return ok and applied
                            end
                            return route.handle(binding,args,currentEffect)
                        end
                        if not Schema.AllowsNow(deliver) then error("MODULE_HANDLER_FAILED") end
                    end})
                if not ok then return false end
            end
        end
        return r.init(ctx)
    end

    local function visit(r, visiting)
        if r.state ~= "REGISTERED" then return ready(r) end
        if visiting[r] then return fail(r,"DEPENDENCY_CYCLE") end
        visiting[r] = true
        for _, id in ipairs(sorted(r.required)) do
            if not records[id] or not visit(records[id], visiting) then
                return fail(r,r.code or "DEPENDENCY_UNAVAILABLE")
            end
        end
        for _, id in ipairs(sorted(r.optional)) do
            if records[id] then visit(records[id],visiting) end
        end
        visiting[r] = nil
        if closed or r.state ~= "REGISTERED" then return false end
        for dependency in pairs(r.required) do
            if not ready(records[dependency]) then return fail(r,"DEPENDENCY_UNAVAILABLE") end
        end
        if deps.runtime.GetState() ~= "RUNNING" then return fail(r,"RUNTIME_UNAVAILABLE") end
        if r.package and not Schema.AllowsNow(deps.packageLoaded,r.package) then return fail(r,"PACKAGE_UNAVAILABLE") end
        if not Schema.AllowsNow(activate,r) or closed or r.state ~= "INITIALIZING" then
            if r.state == "INITIALIZING" then
                r.state = "STOPPING"
                local complete = dispose(r)
                return fail(r,complete and "INITIALIZATION_FAILED" or "CLEANUP_FAILED")
            end
            return false
        end
        r.state = "READY"
        return true
    end
    function host.Start()
        if closed or started then return false end
        started = true
        local all = true
        for _, id in ipairs(ids) do if not visit(records[id],{}) then all=false end end
        return all
    end
    function host.IsReady(id)
        local record = records[id]
        return record ~= nil and ready(record)
    end
    function host.State(id)
        local r = records[id]
        if r then return r.state, r.code end
        return nil, "UNKNOWN_MODULE"
    end
    function host.Stop(id)
        local r = records[id]
        if not r then return false end
        if r.state=="STOPPED" then return true end
        if r.state=="FAILED" then return r.code~="CLEANUP_FAILED" end
        if r.state=="STOPPING" then return false end
        local initialized = r.state=="READY" or r.state=="INITIALIZING"
        r.state = "STOPPING"
        local ok = true
        for _, child in ipairs(ids) do
            local dep = records[child]
            if dep.required[id] and dep.state~="STOPPING" and not host.Stop(child) then ok=false end
        end
        if initialized and not dispose(r) then ok=false end
        if not ok then return fail(r,"CLEANUP_FAILED") end
        r.state = "STOPPED"
        return true
    end
    function host.Close()
        if closed then return clean end
        closed = true
        for _, id in ipairs(ids) do if not host.Stop(id) then clean=false end end
        return clean
    end

    -- Validates and detaches the FULL module section before canonical encoding or pending.
    -- Unknown stored keys block a rewrite, including when a module was removed.
    function host.Freeze(recordsByKey)
        if closed or not started or deps.runtime.GetState()~="RUNNING" then return nil,"NOT_READY" end
        if not Schema.Plain(recordsByKey) then return nil,"INVALID_BUNDLE" end
        local out = {}
        for key in pairs(recordsByKey) do
            if not dataOwners[key] then return nil,"MIGRATION_REQUIRED" end
        end
        for key,r in pairs(dataOwners) do
            if not ready(r) or not r.data then return nil,"OWNER_UNAVAILABLE" end
            local v = recordsByKey[key]
            if v==nil then
                if r.data.required then return nil,"MISSING_MODULE_DATA" end
            else
                local value, code = Schema.Check(r.data.schema,v)
                if not value then return nil,code end
                out[key] = value
            end
        end
        return out
    end
    return host
end

return Host
