-- SPDX-License-Identifier: MPL-2.0
local dir = arg[0]:match("^(.*[/\\])") or "./"
local root = dir.."../src/imperium-core/Server/"
local env = setmetatable({Package={}}, {__index=_ENV})
env.Package.Require = function(name) return assert(loadfile(root..name,"t",env))() end
local Host = env.Package.Require("ModuleHost.lua")
local event = "Imperium.Example.Check"
local function yes() return true end
local function entry(id, init)
    return {grants={},definition={id=id,version="1.0.0",requires_core_api=1,capabilities={},
        requires_modules={},optional_modules={},routes={},OnActivate=init or yes}}
end
local function enable(e,...)
    e.grants={...}
    e.definition.capabilities={...}
end
local function route(e, handler, authorize)
    e.policies={[event]={character=false,authorize=authorize or yes}}
    e.definition.routes[event]={version=1,fields={ok={kind="boolean"}},limit={burst=1,perSecond=1},
        session="READY",character=false,handle=handler or yes}
end
local function data(e)
    e.dataKey="sample"
    e.definition.data={key="sample",required=true,version=2,fields={value={kind="integer",min=0,max=9}}}
end
local function fixture(catalog)
    local h={now=1,sender={},bound=true,online=true,generation="1",listeners={},timers={},destroy={},audits={}}
    local function subscribe(name,fn) assert(not h.listeners[name]); h.listeners[name]=fn;return fn end
    local function unsubscribe(name,fn)
        assert(h.listeners[name]==fn)
        if h.rejectDetach then return false end
        h.listeners[name]=nil
    end
    local deps={runtime={GetState=function() return h.online and "RUNNING" or "FAILED" end,
        GetConfig=function()return {profile="bootstrap"}end,GetLogger=function()return {Info=yes}end},
        timers={SetInterval=function(fn)h.timers[fn]=true;return fn end,
            ClearInterval=function(id)assert(h.timers[id]);h.timers[id]=nil end},
        gateway={events={SubscribeRemote=subscribe,UnsubscribeRemote=unsubscribe},
            players={Subscribe=function(_,f)h.destroy[f]=true;return f end,
                Unsubscribe=function(_,f)assert(h.destroy[f]);h.destroy[f]=nil end},
            audit=function(c)h.audits[c]=true end,nowMs=function()return h.now end,
            resolveSender=function(p)
                if p==h.sender and h.bound then return {sessionId="S",holderId="H",generation=h.generation,engineAccountId="E"} end
            end}}
    h.host=Host.new(catalog,deps)
    return h
end

return function(runner)
    local function test(name,fn) runner:test("module host: "..name,fn) end
    test("required order, optional availability, stop cascade",function()
        local order,child={},nil
        local a=entry("alpha",function(ctx)
            child=ctx
            assert(ctx.HasOptional("extra") and not ctx.HasOptional("absent"))
            order[#order+1]="alpha";return true
        end)
        local z=entry("zulu",function()order[#order+1]="zulu";return true end)
        a.definition.requires_modules={"zulu"};a.definition.optional_modules={"extra","absent"}
        local h=fixture({alpha=a,zulu=z,extra=entry("extra")}).host
        assert(h.Start() and table.concat(order,",")=="zulu,alpha" and not h.Start())
        assert(h.Stop("extra") and not child.HasOptional("extra") and h.State("alpha")=="READY")
        assert(h.Stop("zulu") and h.State("alpha")=="STOPPED" and h.Stop("zulu") and h.Close())
    end)
    test("cycles, missing and failed dependencies isolate branches",function()
        local c={}
        for _,id in ipairs({"a","b","missing","dependent","broken","healthy"}) do c[id]=entry(id) end
        c.a.definition.requires_modules={"b"};c.b.definition.requires_modules={"a"}
        c.missing.definition.requires_modules={"absent"}
        c.dependent.definition.requires_modules={"broken"}
        c.broken.definition.OnActivate=function()error("fixture")end
        local h=fixture(c).host;assert(not h.Start())
        for _,id in ipairs({"a","b","missing","dependent","broken"})do assert(h.State(id)=="FAILED")end
        assert(h.State("healthy")=="READY" and h.Close())
    end)
    test("catalog identity and grants control registration",function()
        for _,cap in ipairs({"admin","restore","migration","persistence","remote"})do
            local e=entry("a");e.definition.capabilities={cap}
            local h=fixture({a=e}).host;assert(not h.Start() and select(2,h.State("a"))=="CAPABILITY_DENIED")
        end
        local e=entry("other");local h=fixture({a=e}).host
        assert(not h.Start() and h.State("a")=="FAILED")
        e=entry("a");e.definition.requires_core_api=2;h=fixture({a=e}).host
        assert(not h.Start() and select(2,h.State("a"))=="INCOMPATIBLE_API")
    end)
    test("conflicting owners all denied before subscribing",function()
        local a,b=entry("a"),entry("b")
        for _,e in ipairs({a,b})do enable(e,"remote");route(e);data(e)end
        local h=fixture({a=a,b=b})
        assert(not h.host.Start() and h.host.State("a")=="FAILED" and h.host.State("b")=="FAILED")
        assert(not next(h.listeners) and not h.host.Freeze({}))
        a.definition.data=nil;b.definition.data=nil;a.dataKey=nil;b.dataKey=nil
        h=fixture({a=a,b=b});assert(not h.host.Start() and not next(h.listeners))
    end)
    test("partial init revokes guard and retires all tracked resources",function()
        local stale
        local e=entry("a",function(ctx)
            stale=ctx.Guard(yes);assert(ctx.Every(10,yes));assert(not stale());return false
        end)
        enable(e,"remote","timer");route(e)
        local h=fixture({a=e})
        assert(not h.host.Start() and not stale())
        assert(not next(h.timers) and not next(h.listeners) and not next(h.destroy))
        assert(not h.host.Start() and h.host.Close())
        e.definition.OnActivate=yes;local fresh=fixture({a=e})
        assert(fresh.host.Start() and not stale() and fresh.host.Close())
    end)
    test("cleanup failure remains observable and cannot revive services",function()
        local ctx
        local e=entry("a",function(c) ctx=c;assert(c.Every(1,yes));return true end)
        enable(e,"config","timer","log")
        e.definition.OnStop=function()assert(not ctx.GetConfig() and not ctx.Info("stale"));error("fixture")end
        local h=fixture({a=e});assert(h.host.Start() and ctx.GetConfig() and ctx.Info("ok"))
        assert(ctx.Persistence==nil and ctx.Register==nil and ctx.Character==nil)
        assert(not h.host.Close() and not h.host.Close() and not next(h.timers))
        assert(select(2,h.host.State("a"))=="CLEANUP_FAILED")
    end)
    test("Gateway keeps sender, payload, quota and late effect checks",function()
        local late,count=nil,0
        local e=entry("a");enable(e,"remote")
        route(e,function(ctx,args,authorized)
            assert(ctx.holderId=="H" and args.ok);count=count+1;late=authorized;return true
        end)
        local h=fixture({a=e});assert(h.host.Start())
        local f=assert(h.listeners[event]);local valid={version=1,ok=true}
        f({},valid);assert(count==0 and h.audits.SENDER_UNVERIFIED)
        f(h.sender,{version=1,ok=string.rep("a",8192)});assert(count==0 and h.audits.INVALID_FIELD)
        h.now=2001;f(h.sender,valid);f(h.sender,valid);assert(count==1 and h.audits.RATE_LIMITED)
        h.generation="2";assert(not late(function()count=count+1 end))
        h.now=4001;f(h.sender,valid);assert(count==2)
        assert(h.host.Close());assert(not late(function()count=count+1 end))
        f(h.sender,valid);assert(count==2 and not next(h.listeners) and not next(h.destroy))
    end)
    test("native cleanup reporting false leaves old route inert",function()
        local calls=0
        local e=entry("a");enable(e,"remote");route(e,function()calls=calls+1;return true end)
        local h=fixture({a=e})
        h.rejectDetach=true
        assert(h.host.Start())
        local saved=h.listeners[event]
        assert(not h.host.Close() and select(2,h.host.State("a"))=="CLEANUP_FAILED")
        saved(h.sender,{version=1,ok=true})
        assert(calls==0 and not h.host.Close())
    end)
    test("character policy belongs to trusted composition and fails closed on loss",function()
        local e=entry("a");enable(e,"remote");local effects=0
        route(e,function()effects=effects+1;return true end,function()error("DB unavailable")end)
        e.policies[event].character=true
        local h=fixture({a=e});assert(not h.host.Start())
        e.definition.routes[event].character=true
        h=fixture({a=e});assert(not h.host.Start())
        e.policies[event].characterContext=function()return "activation:1" end
        h=fixture({a=e});assert(h.host.Start())
        h.listeners[event](h.sender,{version=1,ok=true})
        assert(effects==0 and h.audits.POLICY_DENIED and h.host.Close())
    end)
    test("delayed effect pins character activation and rechecks operator policy",function()
        local late,selection,allowed,effects=nil,"selected1",true,0
        local e=entry("a");enable(e,"remote")
        route(e,function(_,_,current) late=current;return true end,function()return allowed end)
        e.definition.routes[event].character=true
        e.policies[event].character=true
        e.policies[event].characterContext=function()return selection end
        local h=fixture({a=e});assert(h.host.Start())
        local f=h.listeners[event];local args={version=1,ok=true}
        f(h.sender,args)
        local function effect()effects=effects+1;return true end
        assert(late(effect));allowed=false;assert(not late(effect));allowed=true
        selection="selected2";assert(not late(effect))
        selection=nil;h.now=2000;f(h.sender,args);assert(not late(effect))
        assert(effects==1 and h.host.Close())
    end)
    test("full detached versioned bundle rejects missing, retired, unknown or invalid data",function()
        local e=entry("a");data(e)
        local h=fixture({a=e}).host;assert(h.Start())
        local source={sample={version=2,value=3}}
        local frozen=assert(h.Freeze(source));source.sample.value=7
        assert(frozen.sample.value==3)
        assert(not h.Freeze({}) and not h.Freeze({sample={version=1,value=3}}))
        assert(not h.Freeze({sample={version=2,value=10}}) and not h.Freeze({removed={}}))
        assert(h.Stop("a") and not h.Freeze(source) and source.sample.value==7)
        assert(h.Close() and not h.Freeze(source))
    end)
    test("runtime failure and suspended initialization never publish ready services",function()
        local e=entry("a",function()coroutine.yield();return true end)
        local h=fixture({a=e});assert(not h.host.Start() and h.host.State("a")=="FAILED")
        e.definition.OnActivate=yes;h=fixture({a=e});h.online=false
        assert(not h.host.Start() and select(2,h.host.State("a"))=="RUNTIME_UNAVAILABLE")
    end)
    test("resolution and reload resource measurement",function()
        local catalog={}
        for i=1,32 do
            local id=string.format("mod%02d",i)
            local e=entry(id,function(ctx)return ctx.Every(20,yes)end)
            if i>1 then e.definition.requires_modules={string.format("mod%02d",i-1)} end
            enable(e,"timer");catalog[id]=e
        end
        local build,start=0,0
        for _=1,50 do
            local t=os.clock();local h=fixture(catalog);build=build+os.clock()-t
            t=os.clock();assert(h.host.Start());start=start+os.clock()-t
            local n=0;for _ in pairs(h.timers)do n=n+1 end;assert(n==32)
            assert(h.host.Close() and not next(h.timers))
        end
        print(string.format("MODULE BENCH 32 modules, 50 generations, catalog %.3f ms/start %.3f ms per generation; timers 32 -> 0",build*20,start*20))
    end)
end
