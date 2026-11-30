-- SPDX-License-Identifier: MPL-2.0
local Session = assert(loadfile((arg[0]:match("^(.*[/\\])") or "./") .. "../src/imperium-core/Server/Session.lua"))()
local dir=arg[0]:match("^(.*[/\\])") or "./"
local server=dir.."../src/imperium-core/Server/"
local Runtime=assert(loadfile(server.."Runtime.lua"))()
local Logger=assert(loadfile(server.."Logger.lua"))()
local Config=assert(loadfile(server.."Config.lua"))()
local function setup(fail)
    local calls={}
    local console={}
    for _,name in ipairs({"Log","Debug","Warn","Error"}) do
        console[name]=function(_,line) calls[#calls+1]=name..":"..line end
    end
    local deps={createLogger=function(component,level)return Logger.new(console,component,level)end,
        loadConfig=function()
            if fail then return nil,"CONFIG_MISSING" end
            return Config.Validate({schema_version=1,runtime={profile="bootstrap"},logging={level="INFO"}})
        end}
    local rt=Runtime.new(deps)
    return rt,rt.GetFacade(),calls,deps
end
local function retired(f)
    local state,code=f.GetState();assert(state==nil and code=="RUNTIME_UNAVAILABLE")
    local cfg,reason=f.GetConfig();assert(cfg==nil and reason=="CONFIG_UNAVAILABLE")
    local log,why=f.GetLogger("Test");assert(log==nil and why=="SERVICE_NOT_READY")
    assert(f.GetAdmission()=="CLOSED" and f.GetPersistenceState()=="NOT_CONFIGURED")
end
local function bootstrap()
    local events,order={},{}
    local env={Server={GetValue=function()return 0 end,SetValue=function()end},Console={},Server={Subscribe=function()end,GetValue=function()return 0 end,SetValue=function()end},Player={Subscribe=function()end,GetAll=function()return {}end}}
    for _,name in ipairs({"Log","Debug","Warn","Error"})do env.Console[name]=function()end end
    env.File=setmetatable({Exists=function()return true end},{__call=function()return {
        ReadJSON=function()return {schema_version=1,runtime={profile="bootstrap"},logging={level="INFO"}}end,
        HasFailed=function()return false end,Close=function()end}end})
    env.Package={GetName=function()return "imperium-core"end,
        Subscribe=function(name,fn) assert(events[name]==nil);events[name]=fn;order[#order+1]="subscribe:"..name end,
        Require=function(name) if name=="ModuleCatalog.lua" then return {} end; if name=="PlayerIdentity.lua" then return assert(loadfile((arg[0]:match("^(.*[/\\])")or"./").."../src/imperium-core/Server/PlayerIdentity.lua"))() end; if name=="Session.lua" then return Session end;return ({["Runtime.lua"]=Runtime,["Logger.lua"]=Logger,["Config.lua"]=Config})[name]end,
        Export=function(name,value)assert(name=="IMPERIUM");env.IMPERIUM=value;order[#order+1]="export:"..type(value)end}
    setmetatable(env,{__index=_G})
    assert(loadfile(server.."Index.lua","t",env))()
    return env,events,order
end
return function(suite)
    suite:test("unload retires RUNNING without reopening admission",function()
        local rt,f=setup();assert(rt.Start());assert(rt.Unload());retired(f)
        assert(f.Unload==nil and f.Start==nil)
    end)
    suite:test("cached Logger methods stop all four sink calls after unload",function()
        local rt,f,calls=setup();assert(rt.Start());local log=assert(f.GetLogger("Cached"))
        local methods={log.Info,log.Debug,log.Warn,log.Error};assert(log.Info("before unload"))
        assert(rt.Unload());local before=#calls
        for _,fn in ipairs(methods)do local ok,code=fn("after unload");assert(ok==false and code=="SERVICE_NOT_READY")end
        assert(#calls==before)
    end)
    suite:test("unload before Start cannot prepare or restart runtime",function()
        local rt,f,calls=setup();assert(rt.Unload());local ok,code=rt.Start()
        assert(not ok and code=="RUNTIME_UNAVAILABLE" and #calls==0);retired(f)
    end)
    suite:test("FAILED runtime unload is idempotent and cannot restart",function()
        local rt,f=setup(true);assert(not rt.Start());assert(f.GetState()=="FAILED")
        assert(rt.Unload());local ok,code=rt.Unload();assert(not ok and code=="ALREADY_UNLOADED")
        local started,reason=rt.Start();assert(not started and reason=="RUNTIME_UNAVAILABLE");retired(f)
    end)
    suite:test("new runtime does not revive retired facade or Logger",function()
        local first,old=setup();assert(first.Start());local log=old.GetLogger("Old");assert(first.Unload())
        local second,current=setup();assert(second.Start());assert(current~=old and current.GetState()=="RUNNING")
        retired(old);local ok,code=log.Info("old");assert(not ok and code=="SERVICE_NOT_READY")
        assert(current.GetLogger("New").Info("new"))
    end)
    suite:test("unload during Config preparation never publishes services",function()
        local rt,f,calls,deps=setup();local original=deps.loadConfig
        deps.loadConfig=function()rt.Unload();return original()end
        local ok,code=rt.Start();assert(not ok and code=="RUNTIME_UNAVAILABLE");retired(f)
        assert(#calls==1) -- BOOTING diagnostic only; no prepared service or RUNNING log
    end)
    suite:test("Logger factory cannot return a ready service after reentrant unload",function()
        local rt,f,_,deps=setup();assert(rt.Start());local original=deps.createLogger
        deps.createLogger=function(...)rt.Unload();return original(...)end
        local log,code=f.GetLogger("Test");assert(log==nil and code=="SERVICE_NOT_READY");retired(f)
    end)
    suite:test("old Config snapshot is detached data not a live service",function()
        local rt,f=setup();assert(rt.Start());local snapshot=f.GetConfig();assert(rt.Unload())
        snapshot.logging.level="ERROR";retired(f)
        local next_rt,current=setup();assert(next_rt.Start());assert(current.GetConfig().logging.level=="INFO")
    end)
    suite:test("Index unload clears only its own export and retires cached handles",function()
        local env,events=bootstrap();local f=env.IMPERIUM;local get=f.GetState;local log=f.GetLogger("Cached")
        assert(f.GetState()=="RUNNING");events.Unload();assert(env.IMPERIUM==nil);retired(f)
        local state,code=get();assert(state==nil and code=="RUNTIME_UNAVAILABLE")
        assert(log.Info("after unload")==false);events.Unload();assert(env.IMPERIUM==nil)
    end)
    suite:test("Index cleanup preserves a replacement foreign export",function()
        local env,events=bootstrap();local old=env.IMPERIUM;local foreign={};env.IMPERIUM=foreign
        events.Unload();assert(env.IMPERIUM==foreign);retired(old)
    end)
    suite:test("Index registers a single Unload hook before exporting",function()
        local _,events,order=bootstrap()
        assert(order[1]=="subscribe:Unload" and order[2]=="export:table")
        local count=0;for name in pairs(events)do assert(name=="Unload");count=count+1 end
        assert(count==1)
    end)
end