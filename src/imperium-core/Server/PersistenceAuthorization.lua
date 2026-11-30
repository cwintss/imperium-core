-- SPDX-License-Identifier: MPL-2.0
-- Server-only composition boundary; not authentication or an exported client service.
local Bridge = {}
local function identity(v)
    return type(v)=="string" and #v>0 and #v<=128 and v:match("^[%w_-]+$")~=nil
end
local function integer(v)
    return type(v)=="string" and v:match("^[1-9]%d*$")~=nil and
        (#v<19 or (#v==19 and v<="9223372036854775807"))
end
local function plain(v) return type(v)=="table" and getmetatable(v)==nil end
function Bridge.new(Adapter,deps)
    deps=deps or {}
    local getState,getGeneration,getSession,resolve = deps.getRuntimeState,deps.getGeneration,
        deps.getSession,deps.resolveAuthorization
    local connect,validate,schedule,cancel,prepare=deps.connect,deps.validatePayload,deps.schedule,deps.cancel,deps.prepare
    local configured=type(Adapter)=="table" and type(Adapter.new)=="function"
    for _,name in ipairs({"getRuntimeState","getGeneration","getSession","resolveAuthorization",
        "connect","validatePayload","schedule","cancel","prepare"}) do
        if type(deps[name])~="function" then configured=false end
    end
    local alive=true
    local leases={}
    local function lookup(sessionId,characterId)
        if not alive or not configured then return nil end
        local ok,binding=pcall(function()
            if getState()~="RUNNING" then return nil end
            local generation=getGeneration()
            if not identity(generation) then return nil end
            local session=getSession(sessionId)
            if not plain(session) or session.id~=sessionId or session.state~="IDENTIFIED" or
                session.conflict~=false or session.client_ready~=true then return nil end
            -- This dependency is future trusted Core authorization, never client claims.
            local grant=resolve(sessionId,characterId)
            if not plain(grant) or grant.authenticated~=true or grant.sessionId~=sessionId or
                grant.characterId~=characterId or not identity(grant.accountId) or
                not identity(grant.holderId) or not integer(grant.fence) or
                not identity(grant.authorizationId) then return nil end
            -- Providers may be reentrant: check lifecycle again before issuing a lease.
            local latest=getSession(sessionId)
            if not alive or getState()~="RUNNING" or getGeneration()~=generation or
                not plain(latest) or latest.id~=sessionId or latest.state~="IDENTIFIED" or
                latest.conflict~=false or latest.client_ready~=true then return nil end
            return {accountId=grant.accountId,holderId=grant.holderId,fence=grant.fence,
                authorizationId=grant.authorizationId,generation=generation}
        end)
        return ok and binding or nil
    end
    local service={}
    function service.Open(sessionId,characterId)
        if not alive then return nil,"BRIDGE_CLOSED" end
        if not configured then return nil,"AUTHORIZATION_UNAVAILABLE" end
        if type(sessionId)~="string" or #sessionId==0 or #sessionId>256 or not integer(characterId) then
            return nil,"INVALID_SCOPE"
        end
        local binding=lookup(sessionId,characterId)
        if not binding then return nil,"AUTHORIZATION_REQUIRED" end
        local active,revoked=true,false
        local function valid()
            if not active or revoked then return false end
            local now=lookup(sessionId,characterId)
            if not now then revoked=true;return false end
            for _,key in ipairs({"accountId","holderId","fence","authorizationId","generation"}) do
                if now[key]~=binding[key] then revoked=true;return false end
            end
            return true
        end
        local adapter=Adapter.new({prepare=prepare,connect=connect,validatePayload=validate,schedule=schedule,cancel=cancel,
            authorize=function(request)
                if request.characterId~=characterId or not valid() then return nil end
                return {accountId=binding.accountId,holderId=binding.holderId,
                    fence=binding.fence,generation=binding.generation,authorizationId=binding.authorizationId}
            end,
            isCurrent=function(context)
                return valid() and context.accountId==binding.accountId and
                    context.holderId==binding.holderId and context.fence==binding.fence and
                    context.generation==binding.generation
            end})
        local lease={}
        function lease.Submit(request,done)
            -- Adapter validates request fields. No caller-supplied scope is merged in.
            return adapter.Submit(request,done)
        end
        function lease.GetOperation(id) return adapter.GetOperation(id) end
        function lease.Close()
            if not active then return false,"ALREADY_CLOSED" end
            active=false;leases[lease]=nil
            return adapter.Close()
        end
        leases[lease]=lease.Close
        return lease
    end
    function service.Close()
        if not alive then return false,"ALREADY_CLOSED" end
        alive=false
        -- Close may remove entries; snapshot makes iteration independent of mutation.
        local pending={};for _,close in pairs(leases) do pending[#pending+1]=close end
        for _,close in ipairs(pending) do close() end
        return true
    end
    return service
end
return Bridge