-- SPDX-License-Identifier: MPL-2.0
-- Dormant server composition service. No remote handlers, SQL mutation or grant creation.
local Ownership={}
local SQL="SELECT * FROM imperium_ownership.inspect_v1(CAST(:0 AS text),CAST(:1 AS bigint))"
local function id(v)return type(v)=="string"and #v>0 and #v<=128 and v:match("^[%w_-]+$")~=nil end
local function integer(v)return type(v)=="string"and v:match("^[1-9]%d*$")~=nil and(#v<19 or(#v==19 and v<="9223372036854775807"))end
local function plain(v)return type(v)=="table"and getmetatable(v)==nil end
local function native(v)return type(v)=="string"and #v>0 and #v<=256 and not v:find("%c")end
local function copy(c)return {engineAccountId=c.engineAccountId,sessionId=c.sessionId,holderId=c.holderId,generation=c.generation}end
function Ownership.new(deps)
    deps=deps or {}
    local resolve,connect,schedule,cancel=deps.resolveIdentity,deps.connect,deps.schedule,deps.cancel
    -- Native Session counters are not durable writer activation proof across process restart.
    local activation=deps.validateActivation
    local configured=type(resolve)=="function"and type(connect)=="function"and type(schedule)=="function"and type(cancel)=="function"
    local alive,db=true,nil
    local pending={};local count=0
    local function context(sessionId)
        if not alive or not configured or type(sessionId)~="string"then return nil end
        local ok,c=pcall(resolve,sessionId)
        if not ok or not plain(c)or c.sessionId~=sessionId or not native(c.engineAccountId)or
            not id(c.holderId)or not id(c.generation)then return nil end
        return copy(c)
    end
    local function current(c)
        local now=context(c.sessionId)
        if not now then return false end
        for _,k in ipairs({"engineAccountId","sessionId","holderId","generation"})do if now[k]~=c[k]then return false end end
        return true
    end
    local function handle()
        if db then return db end
        local ok,h=pcall(connect)
        if not ok or not h then return nil end
        if not alive then pcall(function()h:Close()end);return nil end
        db=h;return h
    end
    local function parse(rows,err,c,char)
        if err~=nil then return nil,"DB_UNAVAILABLE"end
        if not plain(rows)then return nil,"INVALID_DB_RESULT"end
        if next(rows)==nil then return nil,"ACCESS_DENIED"end
        local n=0;for k in pairs(rows)do if k~=1 then return nil,"INVALID_DB_RESULT"end;n=n+1 end
        if n~=1 or not plain(rows[1])then return nil,"INVALID_DB_RESULT"end
        local r=rows[1]
        if r.character_id~=char or not id(r.account_id)or not integer(r.character_version)or
            not integer(r.ownership_version)or r.lifecycle~="ACTIVE"then return nil,"INVALID_DB_RESULT"end
        -- An ownership read is not a writer lease. A missing/mismatched lease stays read-only.
        local writer=r.lease_state=="HELD"and r.holder_id==c.holderId and r.session_id==c.sessionId and
            r.generation==c.generation and integer(r.fence)and id(r.authorization_id)
        if writer then
            local ok,proof=pcall(function()
                return type(activation)=="function" and activation(copy(c),{characterId=char,accountId=r.account_id,
                    holderId=r.holder_id,sessionId=r.session_id,generation=r.generation,fence=r.fence,
                    authorizationId=r.authorization_id,ownershipVersion=r.ownership_version})
            end)
            writer=ok and proof==true
        end
        return {characterId=char,accountId=r.account_id,characterVersion=r.character_version,
            ownershipVersion=r.ownership_version,access="READ",writeAuthorized=writer==true,
            holderId=writer and r.holder_id or nil,fence=writer and r.fence or nil,
            authorizationId=writer and r.authorization_id or nil}
    end
    local service={}
    function service.Check(sessionId,char,done)
        if type(done)~="function"then return false,"INVALID_CALLBACK"end
        local function reject(code)pcall(done,nil,code);return false,code end
        if not alive then return reject("OWNERSHIP_CLOSED")end
        if not configured then return reject("NOT_CONFIGURED")end
        if not integer(char)then return reject("INVALID_CHARACTER")end
        local c=context(sessionId);if not c then return reject("IDENTITY_REQUIRED")end
        if count>=64 then return reject("CAPACITY_REACHED")end
        local h=handle();if not h then return reject("DB_UNAVAILABLE")end
        if not current(c)then return reject("STALE_IDENTITY")end
        local operation={};pending[operation]=true;count=count+1
        local function finish(value,code)
            if not pending[operation]then return end
            pending[operation]=nil;count=count-1
            if operation.timer then pcall(cancel,operation.timer);operation.timer=nil end
            -- Late replies after disconnect/unload never reach the old consumer.
            if current(c)then pcall(done,value,code)end
        end
        local armed,timer=pcall(schedule,function()finish(nil,"DB_UNAVAILABLE")end,5000)
        if not armed or timer==nil then finish(nil,"TIMER_UNAVAILABLE");return false,"TIMER_UNAVAILABLE"end
        operation.timer=timer
        if not pending[operation]then pcall(cancel,timer);return false,"TIMER_UNAVAILABLE"end
        local ok=pcall(function()h:SelectAsync(SQL,function(rows,err)
            if not pending[operation]then return end
            local value,code=parse(rows,err,c,char);finish(value,code)
        end,c.engineAccountId,char)end)
        if not ok then finish(nil,"DB_UNAVAILABLE");return false,"DB_UNAVAILABLE"end
        return true
    end
    -- Bridge's resolver is synchronous. Read the authoritative DB on every validation;
    -- never turn a prior async response/cache or a caller claim into a current grant.
    function service.ResolveAuthorization(sessionId,char)
        if not integer(char)then return nil end
        local c=context(sessionId);if not c then return nil end
        local h=handle();if not h or not current(c)then return nil end
        local ok,rows,err=pcall(function()return h:Select(SQL,c.engineAccountId,char)end)
        if not ok or not current(c)then return nil end
        local result=parse(rows,err,c,char)
        if not result or not result.writeAuthorized or not current(c) then return nil end
        return {authenticated=true,sessionId=c.sessionId,characterId=char,accountId=result.accountId,
            holderId=c.holderId,fence=result.fence,authorizationId=result.authorizationId}
    end
    function service.Close()
        if not alive then return false,"ALREADY_CLOSED"end;alive=false
        for op in pairs(pending)do if op.timer then pcall(cancel,op.timer)end end
        pending={};count=0
        if db then pcall(function()db:Close()end);db=nil end
        return true
    end
    return service
end
return Ownership
