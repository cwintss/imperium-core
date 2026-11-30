-- SPDX-License-Identifier: MPL-2.0
-- Dormant internal component. Bootstrap does not construct or export this service.
-- No credentials, SQL identifiers or authorization decisions come from Submit callers.
local Adapter = {}
local validationCodes = {SCHEMA_VERSION=true, MISSING_MODULE_DATA=true, MISSING_FIELD=true,
    UNKNOWN_FIELD=true, MIGRATION_REQUIRED=true, MODULE_VALUE_MISMATCH=true, MODULE_UNAVAILABLE=true,
    OWNER_UNAVAILABLE=true}
local SQL = "SELECT imperium_persistence.apply_v1(CAST(:0 AS text),CAST(:1 AS bigint),CAST(:2 AS text),CAST(:3 AS text),CAST(:4 AS bigint),CAST(:5 AS bigint),CAST(:6 AS jsonb)) AS status"
local function identity(v)
    return type(v)=="string" and #v>0 and #v<=128 and v:match("^[%w_-]+$")~=nil
end
local function integer(v)
    return type(v)=="string" and v:match("^[1-9]%d*$")~=nil and
        (#v<19 or (#v==19 and v<="9223372036854775807"))
end
local function copy(r) return {operationId=r.operationId,status=r.status,code=r.code,dispatched=r.dispatched} end
function Adapter.new(deps)
    deps=deps or {}
    -- Copy dependencies: later edits to the composition table do not enable writes.
    local prepare=deps.prepare
    local connect,authorize,current,validate,schedule,cancel = deps.connect,deps.authorize,
        deps.isCurrent,deps.validatePayload,deps.schedule,deps.cancel
    local configured=true
    for _,fn in ipairs({"connect","authorize","isCurrent","validatePayload","schedule","cancel","prepare"}) do
        if type(deps[fn])~="function" then configured=false end
    end
    local alive,db,count=true,nil,0
    local records={}
    local function isCurrent(ctx)
        if not alive then return false end
        local ok,value=pcall(current,ctx)
        return ok and value==true
    end
    local function clear(r)
        if r.timer then pcall(cancel,r.timer);r.timer=nil end
    end
    local function finish(r,status,code,notify)
        if r.finished then return end
        r.finished=true;r.status=status;r.code=code
        -- Keep the UUID result for idempotency, but only unfinished or uncertain
        -- operations count against admission capacity.
        if status~="UNKNOWN" then count=count-1 end
        clear(r)
        local done=r.done;r.done=nil
        if notify and done then pcall(done,copy(r)) end
    end
    local service={}
    function service.Submit(request,done)
        local function reject(code)
            return {operationId=type(request)=="table" and request.operationId or nil,
                status="REJECTED",code=code,dispatched=false}
        end
        if not alive then return reject("ADAPTER_CLOSED") end
        if not configured then return reject("NOT_CONFIGURED") end
        if type(done)~="function" or type(request)~="table" or getmetatable(request)~=nil then return reject("INVALID_REQUEST") end
        for k in pairs(request) do
            if k~="operationId" and k~="characterId" and k~="expectedVersion" and k~="payload" then return reject("INVALID_REQUEST") end
        end
        if not identity(request.operationId) or not integer(request.characterId) or not integer(request.expectedVersion) then return reject("INVALID_REQUEST") end
        -- Only a trusted composition root supplies this policy. Client flags are ignored/rejected.
        local ok,ctx=pcall(authorize,{operationId=request.operationId,characterId=request.characterId,expectedVersion=request.expectedVersion})
        if not ok or type(ctx)~="table" or getmetatable(ctx)~=nil or not identity(ctx.accountId) or
            not identity(ctx.holderId) or not integer(ctx.fence) or not identity(ctx.generation) then return reject("AUTHORIZATION_REQUIRED") end
        if ctx.authorizationId~=nil and not identity(ctx.authorizationId) then return reject("AUTHORIZATION_REQUIRED") end
        ctx={accountId=ctx.accountId,holderId=ctx.holderId,fence=ctx.fence,generation=ctx.generation,authorizationId=ctx.authorizationId or ctx.generation}
        if not isCurrent(ctx) then return reject("STALE_CONTEXT") end
        local valid,payload,reason=pcall(validate,request.payload)
        if not valid or type(payload)~="string" or #payload<3 or #payload>4194304 or payload:match("^%s*null%s*$") then
            return reject(valid and validationCodes[reason] and reason or "INVALID_PAYLOAD")
        end
        -- Validated canonical bytes bind idempotency; no serializer or client fingerprint trust.
        local params={request.operationId,request.characterId,ctx.accountId,ctx.holderId,ctx.fence,request.expectedVersion,payload}
        if not isCurrent(ctx) then return reject("STALE_CONTEXT") end
        if not db then
            local opened,handle=pcall(connect)
            if not opened or not handle then return reject("DB_UNAVAILABLE") end
            if not alive then pcall(function()handle:Close()end);return reject("ADAPTER_CLOSED") end
            if not db then db=handle
            elseif db~=handle then pcall(function()handle:Close()end) end
        end
        if not isCurrent(ctx) or not alive then return reject("STALE_CONTEXT") end
        -- Reserve after the dependency calls, which may reenter Submit.
        local existing=records[request.operationId]
        if existing then
            if existing.generation~=ctx.generation then return reject("STALE_OPERATION") end
            for i=1,7 do if existing.params[i]~=params[i] then return reject("OPERATION_CONFLICT") end end
            return copy(existing) -- no implicit retry, second dispatch or callback registration
        end
        if count>=256 then return reject("CAPACITY_REACHED") end -- never evict UNKNOWN to admit more writes
        local r={operationId=request.operationId,params=params,generation=ctx.generation,status="UNKNOWN",code="PENDING",dispatched=false,done=done}
        records[r.operationId]=r;count=count+1
        local armed,timer=pcall(schedule,function()
            if not r.finished then finish(r,"UNKNOWN","TIMEOUT",isCurrent(ctx)) end
        end,5000)
        if not armed or timer==nil then
            records[r.operationId]=nil;count=count-1;r.done=nil
            return reject("TIMER_UNAVAILABLE")
        end
        r.timer=timer
        if r.finished then clear(r);return copy(r) end
        if not isCurrent(ctx) then finish(r,"UNKNOWN","STALE_CONTEXT",false);return copy(r) end
        local prepared=false
        local function durable(status)
            if prepared or r.finished then return end
            prepared=true
            if not isCurrent(ctx) then finish(r,"UNKNOWN","STALE_CONTEXT",false);return end
            if status~="DURABLE" then
                if status=="CONFLICT" then finish(r,"CONFLICT","PENDING_CONFLICT",true)
                else finish(r,"UNKNOWN","PREPARE_UNCERTAIN",true) end
                return
            end
            r.code="PENDING";r.dispatched=true
            local sent=pcall(function()
                db:SelectAsync(SQL,function(rows,err)
                        if r.finished then return end
                        if not isCurrent(ctx) then finish(r,"UNKNOWN","STALE_CONTEXT",false);return end
                        if err~=nil then finish(r,"UNKNOWN","DATABASE_ERROR",true);return end
                        if type(rows)~="table" or #rows~=1 or type(rows[1])~="table" then finish(r,"UNKNOWN","INVALID_RESPONSE",true);return end
                        local status=rows[1].status
                        if status=="COMMITTED" or status=="REPLAY" or status=="CONFLICT" or status=="REJECTED" then
                            finish(r,status,"DATABASE_RESULT",true)
                        elseif status=="INVALID" or status=="INCOMPLETE" then
                            finish(r,"REJECTED",status,true)
                        else finish(r,"UNKNOWN","INVALID_RESPONSE",true) end
                end,table.unpack(params))
            end)
            if not sent then finish(r,"UNKNOWN","DISPATCH_ERROR",isCurrent(ctx)) end
        end
        r.code="PREPARE_PENDING"
        local envelope={operationId=params[1],characterId=params[2],accountId=params[3],holderId=params[4],
            fence=params[5],expectedVersion=params[6],payload=params[7],generation=ctx.generation,
            authorizationId=ctx.authorizationId}
        local persisted=pcall(prepare,envelope,durable)
        if not persisted then durable("UNKNOWN") end
        return copy(r)
    end
    function service.GetOperation(id)
        if not identity(id) then return nil,"INVALID_OPERATION_ID" end
        local r=records[id];if not r then return nil,"NOT_FOUND_NOT_TERMINAL" end
        return copy(r)
    end
    function service.Close()
        if not alive then return false,"ALREADY_CLOSED" end
        alive=false
        for _,r in pairs(records) do
            if not r.finished then finish(r,"UNKNOWN","ADAPTER_CLOSED",false) end
        end
        if db then pcall(function()db:Close()end);db=nil end
        return true
    end
    return service
end
return Adapter
