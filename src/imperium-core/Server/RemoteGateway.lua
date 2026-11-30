-- SPDX-License-Identifier: MPL-2.0
-- Server composition only. One registry per owning package generation.
local Schema=Package.Require("RemoteSchema.lua")
local Gateway={}

local function clock(now)
    local ok,value=pcall(now)
    if ok and type(value)=="number" and math.tointeger(value) and value>=0 then return value end
end

local function sameBinding(a,b)
    return a.sessionId==b.sessionId and a.holderId==b.holderId
        and a.generation==b.generation and a.engineAccountId==b.engineAccountId
end

local function context(sender,binding)
    return {player=sender,sessionId=binding.sessionId,holderId=binding.holderId,
        generation=binding.generation,engineAccountId=binding.engineAccountId}
end

local function take(bucket, entry, now)
    if now>bucket.at then
        bucket.tokens=math.min(entry.burst, bucket.tokens+(now-bucket.at)*entry.refill)
        bucket.at=now
    end
    if bucket.tokens<1 then return false end
    bucket.tokens=bucket.tokens-1
    return true
end

function Gateway.new(deps)
    local events,players=deps.events,deps.players
    assert(type(events.SubscribeRemote)=="function" and type(events.UnsubscribeRemote)=="function", "remote events required")
    assert(type(players.Subscribe)=="function" and type(players.Unsubscribe)=="function", "Player lifecycle required")
    assert(type(deps.resolveSender)=="function" and type(deps.nowMs)=="function", "trusted sender and clock required")
    local capacity=deps.maxSessions or 128
    assert(type(capacity)=="number" and math.tointeger(capacity) and capacity>=1 and capacity<=1024, "invalid session capacity")
    local resolveSender,nowMs,report=deps.resolveSender,deps.nowMs,deps.audit
    local alive,sessionCount,routeCount=true,0,0
    local closedCleanly
    local sessions,routes,auditTimes={},{},{}
    local service={}

    local function audit(code,now)
        if report and now and (not auditTimes[code] or now>=auditTimes[code]+1000) then
            auditTimes[code]=now
            pcall(report,code)
        end
    end

    local function resolve(sender)
        local kind=type(sender)
        if kind~="table" and kind~="userdata" then return nil end
        local ok,b=pcall(resolveSender,sender)
        if ok and Schema.Plain(b) and type(b.sessionId)=="string" and type(b.holderId)=="string"
            and type(b.generation)=="string" and type(b.engineAccountId)=="string" then
            return context(sender,b)
        end
    end

    local function destroyed(sender)
        if sessions[sender] then
            sessions[sender]=nil
            sessionCount=sessionCount-1
        end
    end
    local destroyListener=players.Subscribe("Destroy",destroyed)
    assert(destroyListener==destroyed, "Player cleanup subscription failed")

    local function dispatch(entry,sender,...)
        if not alive or routes[entry.name]~=entry then return end
        local now=clock(nowMs)
        if not now then return end
        local binding=resolve(sender)
        if not binding then audit("SENDER_UNVERIFIED",now);return end

        local slot=sessions[sender]
        if not slot then
            if sessionCount>=capacity then audit("SESSION_CAPACITY",now);return end
            slot={binding=binding,buckets={}}
            sessions[sender]=slot
            sessionCount=sessionCount+1
        elseif not sameBinding(slot.binding,binding) then
            slot={binding=binding,buckets={}}
            sessions[sender]=slot
        end
        local bucket=slot.buckets[entry.name]
        if not bucket then
            bucket={tokens=entry.burst,at=now}
            slot.buckets[entry.name]=bucket
        end
        if not take(bucket,entry,now) then audit("RATE_LIMITED",now);return end
        if select("#",...)~=1 then audit("INVALID_ARGUMENT_COUNT",now);return end
        local clean,code=Schema.Check(entry.schema,(...))
        if not clean then audit(code,now);return end

        local function current()
            if not alive or routes[entry.name]~=entry or sessions[sender]~=slot then return nil end
            local latest=resolve(sender)
            if latest and sameBinding(binding,latest) then return latest end
        end
        local function withAuthorized(effect)
            local time=clock(nowMs)
            if not time then return false,"CLOCK_UNAVAILABLE" end
            local auth=current()
            if not auth then audit("STALE_SESSION",time);return false,"STALE_SESSION" end
            local args,why=Schema.Check(entry.schema,clean)
            if not args then audit(why,time);return false,why end
            if not Schema.AllowsNow(entry.authorize,context(sender,auth),args) then
                audit("POLICY_DENIED",time);return false,"POLICY_DENIED"
            end
            local latest=current()
            if not latest then audit("STALE_SESSION",time);return false,"STALE_SESSION" end
            args,why=Schema.Check(entry.schema,clean)
            if not args then audit(why,time);return false,why end
            if not pcall(effect,latest,args) then audit("HANDLER_ERROR",time);return false,"HANDLER_ERROR" end
            return true
        end
        withAuthorized(function(auth,args) entry.handle(auth,args,withAuthorized) end)
    end

    function service.Register(name,route)
        if not alive then return false,"GATEWAY_CLOSED" end
        if type(name)~="string" or #name>96 or not name:match("^Imperium%.[%w_]+%.[%w_]+$") then
            return false,"INVALID_EVENT_NAME"
        end
        if routes[name] then return false,"ALREADY_REGISTERED" end
        if routeCount>=32 then return false,"ROUTE_CAPACITY" end
        if not Schema.Plain(route) or type(route.handle)~="function" or type(route.authorize)~="function"
            or not Schema.Plain(route.limit) then return false,"INVALID_ROUTE" end
        local burst,rate=route.limit.burst,route.limit.perSecond
        if type(burst)~="number" or not math.tointeger(burst) or burst<1 or burst>128
            or not Schema.Finite(rate) or rate<=0 or rate>128 then return false,"INVALID_ROUTE" end
        local ok,schema=pcall(Schema.Compile,route.fields,route.version)
        if not ok then return false,"INVALID_SCHEMA" end
        local entry={name=name,schema=schema,authorize=route.authorize,handle=route.handle,burst=burst,refill=rate/1000}
        entry.listener=function(sender,...) dispatch(entry,sender,...) end
        local subscribed,result=pcall(events.SubscribeRemote,name,entry.listener)
        if not subscribed or result~=entry.listener then
            pcall(events.UnsubscribeRemote,name,entry.listener)
            return false,"SUBSCRIPTION_FAILED"
        end
        routes[name]=entry
        routeCount=routeCount+1
        return true
    end

    function service.Close()
        if not alive then return closedCleanly==true end
        alive=false
        local function detached(unsubscribe,name,callback)
            local ok,result=pcall(unsubscribe,name,callback)
            return ok and result~=false
        end
        local clean=detached(players.Unsubscribe,"Destroy",destroyed)
        for name,entry in pairs(routes) do
            if not detached(events.UnsubscribeRemote,name,entry.listener) then clean=false end
        end
        sessions,routes,auditTimes={},{},{}
        closedCleanly=clean
        return clean
    end
    return service
end

return Gateway
