-- SPDX-License-Identifier: MPL-2.0
local Session = assert(loadfile((arg[0]:match("^(.*[/\\])") or "./") .. "../src/imperium-core/Server/Session.lua"))()
local dir = arg[0]:match("^(.*[/\\])") or "./"
local Runtime = assert(loadfile(dir .. "../src/imperium-core/Server/Runtime.lua"))()
local function setup(fault)
    local calls, logs = {}, {}
    local deps = {
        createLogger = function(component, level)
            calls[#calls+1] = "logger:" .. level
            if fault == "logger" or (fault == "service" and level == "INFO") then
                error("PRIVATE_RUNTIME_CANARY")
            end
            return { Info=function()return true end,
                Error=function(_,fields) logs[#logs+1]=fields end }
        end,
        loadConfig = function()
            calls[#calls+1] = "config"
            if fault == "throw_config" then error("PRIVATE_RUNTIME_CANARY") end
            if fault == "config" then return nil,"CONFIG_MISSING" end
            if fault == "unknown_code" then return nil,"PRIVATE_RUNTIME_CANARY" end
            return {GetSnapshot=function()
                return {schema_version=1,runtime={profile="bootstrap"},logging={level="INFO"}}
            end}
        end,
    }
    local rt = Runtime.new(deps)
    return rt, rt.GetFacade(), calls, logs, deps
end
return function(suite)
    suite:test("runtime begins BOOTING with safe fixed states", function()
        local _,f=setup()
        assert(f.GetState()=="BOOTING" and f.GetAdmission()=="CLOSED")
        assert(f.GetPersistenceState()=="NOT_CONFIGURED")
        assert(f.GetConfig()==nil and f.GetLogger("Test")==nil)
        assert(f.Start==nil and f.Transition==nil)
    end)
    suite:test("runtime orders logger config services then RUNNING", function()
        local rt,f,calls=setup()
        assert(rt.Start())
        assert(table.concat(calls,",")=="logger:DEBUG,config,logger:INFO")
        assert(f.GetState()=="RUNNING")
        assert(f.GetConfig().runtime.profile=="bootstrap")
        assert(f.GetLogger("Test"))
    end)
    suite:test("runtime rejects all invalid transition pairs", function()
        for _,from in ipairs({"BOOTING","RUNNING","FAILED","UNKNOWN"}) do
            for _,to in ipairs({"BOOTING","RUNNING","FAILED","UNKNOWN"}) do
                assert(Runtime.CanTransition(from,to)==(from=="BOOTING" and (to=="RUNNING" or to=="FAILED")))
            end
        end
    end)
    suite:test("runtime repeat start after RUNNING has no effects", function()
        local rt,f,calls=setup(); assert(rt.Start()); local n=#calls
        local ok,code=rt.Start()
        assert(ok==false and code=="ALREADY_STARTED" and #calls==n and f.GetState()=="RUNNING")
    end)
    suite:test("runtime repeat start after FAILED has no effects", function()
        local rt,f,calls=setup("config"); assert(not rt.Start()); local n=#calls
        local ok,code=rt.Start()
        assert(ok==false and code=="ALREADY_STARTED" and #calls==n and f.GetState()=="FAILED")
    end)
    for _,entry in ipairs({{"logger","LOGGER_PREPARE_FAILED"},{"config","CONFIG_MISSING"},
        {"throw_config","CONFIG_PREPARE_FAILED"},{"service","SERVICE_PREPARE_FAILED"},
        {"unknown_code","CONFIG_PREPARE_FAILED"}}) do
        suite:test("runtime safely fails "..entry[1], function()
            local rt,f,_,logs=setup(entry[1]); local ok,code=rt.Start()
            assert(ok==false and code==entry[2])
            assert(f.GetState()=="FAILED" and f.GetAdmission()=="CLOSED")
            assert(f.GetPersistenceState()=="NOT_CONFIGURED" and f.GetConfig()==nil)
            local service,reason=f.GetLogger("Test")
            assert(service==nil and reason=="SERVICE_NOT_READY")
            for _,record in ipairs(logs) do assert(record.code~="PRIVATE_RUNTIME_CANARY") end
        end)
    end
    suite:test("runtime blocks reentrant starts and partial services", function()
        local rt,f,calls,_,deps=setup()
        local original=deps.loadConfig
        deps.loadConfig=function()
            local ok,code=rt.Start()
            assert(not ok and code=="ALREADY_STARTED")
            assert(f.GetState()=="BOOTING" and f.GetConfig()==nil and f.GetLogger("Test")==nil)
            return original()
        end
        assert(rt.Start() and f.GetState()=="RUNNING" and #calls==3)
    end)
    suite:test("runtime catches later logger factory exceptions", function()
        local rt,f,_,_,deps=setup(); assert(rt.Start())
        deps.createLogger=function()error("PRIVATE_RUNTIME_CANARY")end
        local service,code=f.GetLogger("Test")
        assert(service==nil and code=="LOGGER_UNAVAILABLE")
        assert(f.GetState()=="RUNNING")
    end)
    suite:test("runtime reaches FAILED even if error sink throws", function()
        local rt,f,_,_,deps=setup("config")
        deps.createLogger=function()return {Info=function()return true end,Error=function()error("PRIVATE")end}end
        local no_throw,ok,code=pcall(rt.Start)
        assert(no_throw and not ok and code=="CONFIG_MISSING" and f.GetState()=="FAILED")
    end)
    suite:test("bootstrap reports initial Logger failure through safe native fallback", function()
        local output={}
        local env={Server={GetValue=function()return 0 end,SetValue=function()end},Console={Error=function(format,line)assert(format=="%s");output[#output+1]=line end}}
        env.Package={Subscribe=function()end,Require=function(name) if name=="PlayerIdentity.lua" then return assert(loadfile((arg[0]:match("^(.*[/\\])")or"./").."../src/imperium-core/Server/PlayerIdentity.lua"))() end; if name=="Session.lua" then return Session end;
            if name=="Runtime.lua" then return Runtime end
            if name=="Logger.lua" then return {new=function()error("PRIVATE_LOGGER_CANARY")end} end
            return {}
        end,Export=function(_,value)env.IMPERIUM=value end}
        setmetatable(env,{__index=_G})
        assert(loadfile(dir.."../src/imperium-core/Server/Index.lua","t",env))()
        assert(env.IMPERIUM.GetState()=="FAILED" and env.IMPERIUM.GetLogger("Test")==nil)
        assert(#output==1 and output[1]:find("LOGGER_PREPARE_FAILED",1,true))
        assert(not output[1]:find("PRIVATE_LOGGER_CANARY",1,true))
    end)
end