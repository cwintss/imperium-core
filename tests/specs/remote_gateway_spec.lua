-- SPDX-License-Identifier: MPL-2.0
local dir=arg[0]:match("^(.*[/\\])") or "./"
local root=dir.."../src/imperium-core/Server/"
local function loadModule(name,env)
    return assert(loadfile(root..name..".lua","t",env or _ENV))()
end
local Schema=loadModule("RemoteSchema")
local Gateway=loadModule("RemoteGateway",setmetatable({Package={Require=function(name)
    assert(name=="RemoteSchema.lua");return Schema
end}},{__index=_ENV}))
local Identity,Session=loadModule("PlayerIdentity"),loadModule("Session")

local function bus()
    local handlers={}
    local api={}
    function api.Subscribe(name,fn)
        handlers[name]=handlers[name] or {}
        table.insert(handlers[name],fn)
        return fn
    end
    function api.Unsubscribe(name,fn)
        for i,value in ipairs(handlers[name] or {}) do
            if fn==value then table.remove(handlers[name],i);return end
        end
    end
    function api.Emit(name,...)
        for _,fn in ipairs(handlers[name] or {}) do assert(fn(...)==nil) end
    end
    function api.Count(name) return #(handlers[name] or {}) end
    function api.Callback(name) return (handlers[name] or {})[1] end
    return api
end

local event="Imperium.Test.Check"
local operation="9a9a37bd-3efe-4c24-9b10-3ddf2cec040f"
local function input()
    return {version=1,characterId="10",operationId=operation,label="check",
        details={mode="inspect",amount=2,weight=0.25,enabled=false}}
end

local function fixture(capacity)
    local h={now=1000,audit={},identityChecks=0,policyChecks=0,handled=0,commits=0,
        generation="1",available=true,owners={alpha="10",beta="20"},permissions={alpha=true,beta=true},inventory={}}
    local server,players,remote=bus(),bus(),bus()
    h.remote,h.players=remote,players
    players.GetAll=function()return h.inventory end
    local sessions=Session.new(function()return true end,nil,1)
    Session.Bind(sessions,server,players)
    local identity=Identity.Bind(sessions,server,players,{
        getRuntimeState=function()return "RUNNING" end,
        getGeneration=function()return h.generation end,
    })
    h.sessions,h.identity=sessions,identity
    local deps={
        events={SubscribeRemote=remote.Subscribe,UnsubscribeRemote=remote.Unsubscribe},
        players=players,maxSessions=capacity,nowMs=function()return h.now end,
        resolveSender=function(p)
            h.identityChecks=h.identityChecks+1
            return identity.ResolveRemoteSender(p)
        end,
        audit=function(code,...)assert(select("#",...)==0);h.audit[#h.audit+1]=code end,
    }
    h.deps=deps
    h.gateway=Gateway.new(deps)
    function h.spawn(account,unready)
        local p={GetAccountID=function()return account end}
        h.inventory[#h.inventory+1]=p
        server.Emit("PlayerConnect",nil,account)
        players.Emit("Spawn",p)
        if not unready then players.Emit("Ready",p) end
        return p
    end
    function h.destroy(p)
        players.Emit("Destroy",p)
        for i,value in ipairs(h.inventory) do
            if value==p then table.remove(h.inventory,i);return end
        end
    end
    function h.disconnect(account)server.Emit("PlayerDisconnect",nil,account)end
    h.sender=h.spawn("alpha")
    h.entity={valid=true}
    h.route={version=1,limit={burst=2,perSecond=2},fields={
        operationId={kind="uuid"},characterId={kind="characterId"},label={kind="string",max=12},
        details={kind="object",fields={mode={kind="enum",values={"inspect","preview"}},
            amount={kind="integer",min=1,max=4},weight={kind="number",min=0,max=1},enabled={kind="boolean",optional=true}}},
        entity={kind="entity",optional=true,validate=function(value)return value==h.entity and value.valid end},
    }}
    function h.route.authorize(ctx,data)
        h.policyChecks=h.policyChecks+1
        if h.onAuthorize then h.onAuthorize(ctx,data) end
        return h.available and h.permissions[ctx.engineAccountId]==true and h.owners[ctx.engineAccountId]==data.characterId
    end
    function h.route.handle(ctx,data,withAuthorized)
        h.handled=h.handled+1
        h.lastContext,h.lastInput=ctx,data
        h.complete=function()
            return withAuthorized(function(fresh,payload)
                assert(fresh.sessionId==ctx.sessionId and payload.operationId==operation)
                h.commits=h.commits+1
            end)
        end
    end
    function h.start()
        assert(h.gateway.Register(event,h.route))
    end
    function h.send(value,sender)remote.Emit(event,sender or h.sender,value)end
    return h
end

return function(r)
    local function test(name,fn) r:test("remote gateway "..name,fn) end
    test("valid versioned request derives exact trusted sender",function()
        local h=fixture();h.start();local request=input();request.entity=h.entity
        h.send(request)
        assert(h.handled==1 and h.lastInput~=request and h.lastInput.details~=request.details)
        assert(h.lastInput.details.enabled==false and h.lastContext.player==h.sender
            and h.lastContext.engineAccountId=="alpha")
        h.lastInput.operationId="changed";request.operationId="changed again"
        assert(h.complete() and h.commits==1 and h.policyChecks==2)
    end)
    for _,field in ipairs({"accountId","sessionId","holderId","admin","role","permission","fencing","ownership","generation","action"}) do
        test("rejects undeclared client authority field "..field,function()
            local h=fixture();h.start();local request=input();request[field]="malicious"
            h.send(request)
            assert(h.audit[1]=="UNKNOWN_FIELD" and h.policyChecks==0 and h.handled==0 and h.commits==0)
        end)
    end
    test("does not dispatch unknown or sensitive service names",function()
        local h=fixture();h.start()
        for _,name in ipairs({"Imperium.Persistence.Save","Imperium.Operator.Restore","Imperium.Migration.Apply","Unknown"}) do
            assert(h.remote.Count(name)==0);h.remote.Emit(name,h.sender,input())
        end
        assert(h.policyChecks==0 and h.handled==0)
    end)
    test("foreign character ID is well formed but ownership policy denies",function()
        local h=fixture();h.start();local request=input();request.characterId="20"
        h.send(request);assert(h.audit[1]=="POLICY_DENIED" and h.policyChecks==1 and h.handled==0)
    end)
    local malformed={
        {"bad uuid","INVALID_FIELD",function(v)v.operationId="not-uuid"end},
        {"bad characterId","INVALID_FIELD",function(v)v.characterId="9223372036854775808"end},
        {"leading zero","INVALID_FIELD",function(v)v.characterId="010"end},
        {"oversized string","INVALID_FIELD",function(v)v.label=string.rep("!",1024)end},
        {"unknown enum","INVALID_FIELD",function(v)v.details.mode="WRITE"end},
        {"wrong scalar type","INVALID_FIELD",function(v)v.details.enabled=0 end},
        {"noninteger","INVALID_FIELD",function(v)v.details.amount=1.5 end},
        {"out of range","INVALID_FIELD",function(v)v.details.amount=12 end},
        {"NaN","INVALID_FIELD",function(v)v.details.weight=0/0 end},
        {"infinity","INVALID_FIELD",function(v)v.details.weight=math.huge end},
        {"absent field","MISSING_FIELD",function(v)v.details.amount=nil end},
        {"wrong version","SCHEMA_VERSION",function(v)v.version=2 end},
        {"absent version","SCHEMA_VERSION",function(v)v.version=nil end},
        {"huge nested table","UNKNOWN_FIELD",function(v)for i=1,10000 do v.details[i]=i end end},
        {"nested cycle in scalar","INVALID_FIELD",function(v)v.details.weight=v end},
        {"invalid entity","INVALID_ENTITY",function(v)v.entity={}end},
        {"metatable","INVALID_FIELD",function(v)setmetatable(v.details,{__index=function()error("unexpected lookup")end})end},
    }
    for _,case in ipairs(malformed) do
        test(case[1].." fails before policy",function()
            local h=fixture();h.start();local request=input();case[3](request);h.send(request)
            assert(h.audit[1]==case[2] and h.policyChecks==0 and h.handled==0)
        end)
    end
    test("missing payload, extra argument and scalar are distinct invalid requests",function()
        local h=fixture();h.route.limit.burst=3;h.start()
        h.remote.Emit(event,h.sender);h.remote.Emit(event,h.sender,input(),nil);h.send("bad")
        assert(h.audit[1]=="INVALID_ARGUMENT_COUNT" and h.audit[2]=="INVALID_FIELD" and h.policyChecks==0)
    end)
    test("entity invalidated between request and response suppresses effect",function()
        local h=fixture();h.start();local request=input();request.entity=h.entity;h.send(request)
        h.entity.valid=false
        local ok,why=h.complete()
        assert(not ok and why=="INVALID_ENTITY" and h.commits==0)
    end)
    test("quotas are isolated by Session and route and refill on server time",function()
        local h=fixture();h.start()
        assert(h.gateway.Register("Imperium.Test.Other",h.route))
        h.send(input());h.send(input());h.send(input())
        assert(h.handled==2 and h.audit[1]=="RATE_LIMITED" and h.policyChecks==2)
        h.remote.Emit("Imperium.Test.Other",h.sender,input())
        local other=h.spawn("beta")
        local req=input();req.characterId="20";h.send(req,other)
        h.now=500;h.send(input());h.now=1499;h.send(input())
        assert(h.handled==4)
        h.now=1500;h.send(input());assert(h.handled==5)
    end)
    test("unverified sender and conflicting second Player never use the owner's quota",function()
        local h=fixture();h.route.limit.burst=1;h.start()
        local duplicate=h.spawn("alpha")
        h.send(input(),{GetAccountID=h.sender.GetAccountID})
        h.send(input(),duplicate);h.disconnect("alpha");h.destroy(duplicate)
        h.send(input());h.send(input())
        assert(h.handled==1 and h.policyChecks==1 and h.audit[1]=="SENDER_UNVERIFIED" and h.audit[2]=="RATE_LIMITED")
    end)
    test("unready sender is denied until server Ready",function()
        local h=fixture();h.start();local p=h.spawn("beta",true);local req=input();req.characterId="20"
        h.send(req,p);assert(h.handled==0 and h.audit[1]=="SENDER_UNVERIFIED")
        h.players.Emit("Ready",p);h.send(req,p);assert(h.handled==1)
    end)
    test("exact Destroy frees capacity; late event and old callback cannot touch reconnect",function()
        local h=fixture(1);h.route.limit.burst=1;h.start();h.send(input())
        local old=h.complete;local prior=h.lastContext.sessionId
        local second=h.spawn("beta");h.send(input(),second);assert(h.audit[1]=="SESSION_CAPACITY")
        h.destroy(h.sender);h.send(input())
        local new=h.spawn("alpha")
        h.disconnect("alpha");assert(not old() and h.commits==0)
        h.send(input(),new)
        assert(h.handled==2 and h.lastContext.sessionId~=prior and h.complete())
    end)
    test("old generation and late database callback cannot publish",function()
        local h=fixture();h.start();h.send(input());local old=h.complete;h.generation="2"
        h.send(input());local ok,why=old()
        assert(not ok and why=="STALE_SESSION" and h.handled==1 and h.commits==0)
    end)
    test("mid-policy Session change cannot dispatch handler",function()
        local h=fixture();h.start();h.onAuthorize=function()h.destroy(h.sender)end
        h.send(input());assert(h.audit[1]=="STALE_SESSION" and h.handled==0)
    end)
    test("revocation and backend failure are rechecked before deferred effect",function()
        local h=fixture();h.start();h.send(input());local old=h.complete
        h.permissions.alpha=false
        local ok,why=old();assert(not ok and why=="POLICY_DENIED")
        h.permissions.alpha=true;h.available=false
        ok,why=old();assert(not ok and why=="POLICY_DENIED")
        assert(h.commits==0 and h.policyChecks==3)
    end)
    test("audit uses fixed codes, is throttled, and handles exceptions",function()
        local h=fixture();h.route.limit.burst=1
        h.route.authorize=function()error("database credentials must stay private")end
        h.start()
        for _=1,100 do h.send(input()) end
        assert(#h.audit==2 and h.audit[1]=="POLICY_DENIED" and h.audit[2]=="RATE_LIMITED" and h.handled==0)
        h.now=2000;h.send(input());assert(#h.audit==3 and h.audit[3]=="POLICY_DENIED")
    end)
    test("handler error is contained; other player remains usable",function()
        local h=fixture();local original=h.route.handle
        h.route.handle=function(ctx,...)if ctx.player==h.sender then error("private") end;original(ctx,...)end
        h.start();h.send(input())
        local b=h.spawn("beta");local req=input();req.characterId="20";h.send(req,b)
        assert(h.audit[1]=="HANDLER_ERROR" and h.handled==1 and h.lastContext.player==b)
    end)
    test("invalid clock rejects before Session lookup",function()
        local h=fixture();h.start();h.now="1000";h.send(input());assert(h.identityChecks==0 and h.handled==0)
    end)
    test("duplicate registration and exact unsubscription preserve other callbacks",function()
        local h=fixture();h.start();h.send(input())
        local old=h.complete;local stale=h.remote.Callback(event);local count=0
        local other=h.remote.Subscribe(event,function()count=count+1 end)
        local ok,why=h.gateway.Register(event,h.route);assert(not ok and why=="ALREADY_REGISTERED")
        assert(h.gateway.Close() and h.remote.Count(event)==1 and h.remote.Callback(event)==other)
        stale(h.sender,input());assert(not old() and h.handled==1)
        h.gateway=Gateway.new(h.deps);h.start();h.send(input())
        assert(count==1 and h.handled==2 and h.gateway.Close() and h.remote.Count(event)==1)
    end)
    test("rejects schema amplification, cycles and undeclared entity checks at registration",function()
        local h=fixture();local fields={};for i=1,17 do fields["x"..i]={kind="boolean"} end
        h.route.fields=fields
        local ok,why=h.gateway.Register(event,h.route);assert(not ok and why=="INVALID_SCHEMA")
        local cycle={kind="object",fields={}};cycle.fields.loop=cycle;h.route.fields={loop=cycle}
        ok,why=h.gateway.Register(event,h.route);assert(not ok and why=="INVALID_SCHEMA")
        h.route.fields={thing={kind="entity"}}
        ok,why=h.gateway.Register(event,h.route);assert(not ok and why=="INVALID_SCHEMA" and h.remote.Count(event)==0)
    end)
    test("registered schema and limit are insulated from route changes",function()
        local h=fixture();h.start();h.route.version=2;h.route.limit.burst=100
        h.route.fields.label.max=10000;h.route.authorize=function()return false end
        h.send(input());h.send(input());h.send(input())
        assert(h.handled==2 and h.audit[1]=="RATE_LIMITED")
    end)
    test("yielding permission check cannot leave a deferred effect",function()
        local h=fixture();h.start()
        h.onAuthorize=function()coroutine.yield()end
        local incoming=coroutine.create(function()h.send(input())end)
        assert(coroutine.resume(incoming))
        assert(coroutine.status(incoming)=="dead" and h.audit[1]=="POLICY_DENIED" and h.handled==0)
    end)
    test("yielding entity validator cannot suspend a post-authorization effect",function()
        local h=fixture();local validations=0
        h.route.fields.entity.validate=function()
            validations=validations+1
            if validations==3 then coroutine.yield()end
            return true
        end
        h.start();local payload=input();payload.entity=h.entity
        local incoming=coroutine.create(function()h.send(payload)end)
        assert(coroutine.resume(incoming))
        assert(coroutine.status(incoming)=="dead" and h.audit[1]=="INVALID_ENTITY" and h.handled==0)
    end)
    test("failed native cleanup stays visible and the retained listener stays inert",function()
        local h=fixture()
        local native=h.deps.events
        -- Install a gateway with an unsubscription failure, separate from the fixture's original.
        assert(h.gateway.Close())
        native.UnsubscribeRemote=function()error("unsubscribe failed")end
        h.gateway=Gateway.new(h.deps);h.start();h.send(input())
        assert(not h.gateway.Close() and not h.gateway.Close())
        h.send(input());assert(not h.complete() and h.handled==1 and h.commits==0)
    end)
end
