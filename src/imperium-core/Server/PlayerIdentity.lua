-- SPDX-License-Identifier: MPL-2.0
-- Native identity observation only. No client claims, login, DB calls or character grants by default.
local Identity={}
local function account(v)return type(v)=="string"and #v>0 and #v<=256 and not v:find("%c")end
local function identifier(v)return type(v)=="string"and #v>0 and #v<=128 and v:match("^[%w_-]+$")~=nil end
local function integer(v)return type(v)=="string"and v:match("^[1-9]%d*$")~=nil and (#v<19 or(#v==19 and v<="9223372036854775807"))end
function Identity.Bind(sessions,_server,player,lifecycle,ownership)
    local alive,serial=true,0
    local observed={};local subscriptions={}
    local state,generation=lifecycle.getRuntimeState,lifecycle.getGeneration
    local report=lifecycle.report
    local revoked=lifecycle.onIdentityRevoked
    local function revoke(r)
        if r.revoked then return end;r.revoked=true
        if r.sessionId and type(revoked)=="function"then pcall(revoked,r.sessionId)end
    end
    local function note(code)if report then pcall(report,code)end end
    local function running()
        if not alive then return nil end
        local ok,value=pcall(function()if state()~="RUNNING"then return nil end;local g=generation();if identifier(g)then return g end end)
        return ok and value or nil
    end
    local function nativeAccount(p)
        -- No client-supplied table can join this inventory through this component.
        local ok,value=pcall(function()
            local found=false;for _,candidate in pairs(player.GetAll())do if candidate==p then found=true;break end end
            if not found then return nil end
            return p:GetAccountID()
        end)
        return ok and account(value)and value or nil
    end
    local function observe(p)
        local g=running();local native=g and nativeAccount(p)
        if not native then note("identity_invalid_native_source");return end
        local prior=observed[p]
        if prior then if prior.account~=native or prior.generation~=g then revoke(prior)end;return end
        serial=serial+1
        observed[p]={account=native,generation=g,holderId="native-"..g.."-"..serial}
        note("identity_native_observed")
    end
    local function binding(p,r)
        if r.revoked then return nil end
        if running()~=r.generation or nativeAccount(p)~=r.account then revoke(r);return nil end
        local ok,s=pcall(sessions.ResolveEnginePlayer,p,r.account)
        if not ok or type(s)~="table"then return nil end
        if r.sessionId and r.sessionId~=s.id then revoke(r);return nil end
        r.sessionId=s.id
        return s
    end
    local service={}
    local function trusted(r,s)
        if s and s.client_ready==true then
            return {engineAccountId=r.account,sessionId=s.id,holderId=r.holderId,generation=r.generation}
        end
    end
    function service.GetStatus(sessionId)
        if not running()then return nil,"IDENTITY_UNAVAILABLE"end
        for p,r in pairs(observed)do
            local s=binding(p,r)
            if s and s.id==sessionId then
                return {sessionId=s.id,generation=r.generation,ready=s.client_ready==true,source="NATIVE_PLAYER",characterAuthorization="NOT_CONFIGURED"}
            end
        end
        return nil,"IDENTITY_UNPROVEN"
    end
    -- INTERNAL server composition only. Never exported or accepted from a remote event.
    -- A fresh copy carries native provenance to the ownership reader, not character authority.
    function service.ResolveTrustedBinding(sessionId)
        if type(sessionId)~="string" then return nil end
        for p,r in pairs(observed)do
            local current=binding(p,r)
            if current and current.id==sessionId then
                return trusted(r,current)
            end
        end
        return nil
    end
    -- Only for the sender supplied by the server's remote event callback.
    function service.ResolveRemoteSender(p)
        local r=observed[p]
        if r then return trusted(r,binding(p,r)) end
    end
    function service.ResolveAuthorization(sessionId,characterId)
        if type(sessionId)~="string"or not integer(characterId)or type(ownership)~="function"then return nil end
        for p,r in pairs(observed)do
            local s=binding(p,r)
            if s and s.id==sessionId and s.client_ready==true then
                -- A separate trusted ownership source must bind platform identity to app account/character.
                local ok,grant=pcall(ownership,{engineAccountId=r.account,sessionId=s.id,holderId=r.holderId,generation=r.generation},characterId)
                local latest=binding(p,r)
                if ok and type(grant)=="table"and getmetatable(grant)==nil and latest and latest.id==s.id and latest.client_ready==true and
                    grant.sessionId==s.id and grant.characterId==characterId and grant.holderId==r.holderId and
                    identifier(grant.accountId)and integer(grant.fence)and identifier(grant.authorizationId)then
                    return {authenticated=true,sessionId=s.id,characterId=characterId,holderId=r.holderId,
                        accountId=grant.accountId,fence=grant.fence,authorizationId=grant.authorizationId}
                end
                return nil
            end
        end
        return nil
    end
    local function subscribe(api,name,fn)
        api.Subscribe(name,fn);subscriptions[#subscriptions+1]={api=api,name=name,fn=fn}
    end
    subscribe(player,"Spawn",observe)
    subscribe(player,"Ready",function(p)
        -- Ready alone cannot create identity. Only a previous native Spawn is accepted.
        if observed[p] and binding(p,observed[p])then note("identity_native_ready")end
    end)
    -- Session counts PlayerDisconnect as an observation. It identifies an account,
    -- so revoking here could retire a different Player's active identity.
    subscribe(player,"Destroy",function(p)if observed[p]then revoke(observed[p]);observed[p]=nil;note("identity_native_destroyed")end end)
    function service.Close()
        if not alive then return false,"ALREADY_CLOSED"end;alive=false;for _,r in pairs(observed)do revoke(r)end;observed={}
        for _,s in ipairs(subscriptions)do if type(s.api.Unsubscribe)=="function"then pcall(s.api.Unsubscribe,s.name,s.fn)end end
        subscriptions={};return true
    end
    return service
end
return Identity
