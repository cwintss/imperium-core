-- SPDX-License-Identifier: MPL-2.0
local Session = assert(loadfile((arg[0]:match("^(.*[/\\])") or "./") .. "../src/imperium-core/Server/Session.lua"))()
local dir = arg[0]:match("^(.*[/\\])") or "./"
local server = dir .. "../src/imperium-core/Server/"
local Config = assert(loadfile(server .. "Config.lua"))()
local Logger = assert(loadfile(server .. "Logger.lua"))()
local Runtime = assert(loadfile(server .. "Runtime.lua"))()
local function valid() return {schema_version=1,runtime={profile="bootstrap"},logging={level="INFO"}} end
local function files(data, mode)
    local closed = 0
    return {exists=function() return mode ~= "missing" end, open=function()
        if mode == "open" then error("SECRET") end
        return { ReadJSON=function() if mode == "json" then error("SECRET") end; return data end,
            HasFailed=function() return mode == "read" end,
            Close=function() closed=closed+1 end }
    end}, function() return closed end
end
return function(suite)
    suite:test("config valid fake File ReadJSON load and close", function()
        local f, closed=files(valid()); local cfg=assert(Config.Load(f,"config.json"))
        assert(cfg.GetSnapshot().schema_version==1 and closed()==1)
    end)
    for _, mode in ipairs({"missing","open","json","read"}) do
        suite:test("config safely rejects "..mode, function()
            local f,closed=files(valid(),mode); local cfg,code=Config.Load(f,"config.json")
            local expected={missing="CONFIG_MISSING",open="CONFIG_READ_FAILED",json="CONFIG_JSON_INVALID",read="CONFIG_READ_FAILED"}
            assert(cfg==nil and code==expected[mode])
            assert(closed()==((mode=="missing" or mode=="open") and 0 or 1))
        end)
    end
    suite:test("config schema and root types rejected", function()
        for _,value in ipairs({false,1,"secret",{},{schema_version="1"}}) do
            assert(Config.Validate(value)==nil)
        end
        assert(Config.Validate(nil)==nil)
    end)
    suite:test("config rejects unknown keys at every level", function()
        local a=valid(); a.password="CANARY"; assert(Config.Validate(a)==nil)
        a=valid(); a.runtime.secret="CANARY"; assert(Config.Validate(a)==nil)
        a=valid(); a.logging.token="CANARY"; assert(Config.Validate(a)==nil)
    end)
    suite:test("config rejects full profile and wrong nested types", function()
        local a=valid(); a.runtime.profile="full"; assert(Config.Validate(a)==nil)
        a=valid(); a.runtime=false; assert(Config.Validate(a)==nil)
        a=valid(); a.logging.level=2; assert(Config.Validate(a)==nil)
        a=valid(); a.logging.level="TRACE"; assert(Config.Validate(a)==nil)
    end)
    suite:test("config snapshot and input mutations cannot affect internal data", function()
        local data=valid(); local cfg=assert(Config.Validate(data))
        data.logging.level="ERROR"
        local copy=cfg.GetSnapshot(); copy.logging.level="DEBUG"; copy.runtime.profile="full"
        assert(cfg.GetSnapshot().logging.level=="INFO")
        assert(cfg.GetSnapshot().runtime.profile=="bootstrap")
    end)
    local function v2()
        return {schema_version=2,runtime={profile="production"},logging={level="INFO"},
            persistence={enabled=true,host="127.0.0.1",port=5432,database="imperium",
                roles={write="imperium_write_app",read="imperium_read_app",recon="imperium_recon_app"},
                pool={write=10,read=4}}}
    end
    suite:test("config v2 persistence snapshot is a validated copy", function()
        local data=v2(); local cfg=assert(Config.Validate(data))
        local snap=cfg.GetSnapshot()
        assert(snap.schema_version==2 and snap.runtime.profile=="production")
        assert(snap.persistence.enabled==true and snap.persistence.port==5432 and snap.persistence.database=="imperium")
        assert(snap.persistence.roles.write=="imperium_write_app" and snap.persistence.pool.read==4)
        data.persistence.roles.write="changed"; snap.persistence.port=1
        assert(cfg.GetSnapshot().persistence.roles.write=="imperium_write_app" and cfg.GetSnapshot().persistence.port==5432)
    end)
    suite:test("config v2 accepts integral JSON floats and disabled persistence", function()
        local data=v2(); data.schema_version=2.0; data.persistence.port=5432.0; data.persistence.pool.write=4.0
        local snap=assert(Config.Validate(data)).GetSnapshot()
        assert(math.type(snap.persistence.port)=="integer" and snap.persistence.pool.write==4)
        data=v2(); data.persistence={enabled=false}
        assert(assert(Config.Validate(data)).GetSnapshot().persistence.enabled==false)
        data=v2(); data.persistence={enabled=false,host="127.0.0.1"}
        assert(select(2,Config.Validate(data))=="CONFIG_PERSISTENCE_INVALID")
    end)
    suite:test("config v2 rejects credentials, remote hosts and unsafe names", function()
        local cases={
            function(d) d.persistence.password="CANARY" end,
            function(d) d.persistence.roles.password="CANARY" end,
            function(d) d.persistence.host="10.0.0.5" end,
            function(d) d.persistence.host="db.example" end,
            function(d) d.persistence.port=0 end,
            function(d) d.persistence.port=5432.5 end,
            function(d) d.persistence.port="5432" end,
            function(d) d.persistence.database="imperium; DROP" end,
            function(d) d.persistence.database="Imperium" end,
            function(d) d.persistence.roles.read=nil end,
            function(d) d.persistence.roles.write=string.rep("a",64) end,
            function(d) d.persistence.pool.write=33 end,
            function(d) d.persistence.pool.read=0 end,
            function(d) d.persistence.enabled="true" end,
            function(d) d.persistence=nil end,
        }
        for index,mutate in ipairs(cases) do
            local d=v2(); mutate(d)
            local cfg,code=Config.Validate(d)
            assert(cfg==nil and code=="CONFIG_PERSISTENCE_INVALID", index)
        end
    end)
    suite:test("config v1 stays bootstrap-only and v2 profile is bounded", function()
        local a=valid(); a.persistence={enabled=false}; assert(select(2,Config.Validate(a))=="CONFIG_FIELDS_INVALID")
        a=valid(); a.runtime.profile="production"; assert(select(2,Config.Validate(a))=="CONFIG_PROFILE_INVALID")
        a=v2(); a.runtime.profile="full"; assert(select(2,Config.Validate(a))=="CONFIG_PROFILE_INVALID")
        a=v2(); a.schema_version=3; assert(select(2,Config.Validate(a))=="CONFIG_SCHEMA_INVALID")
        assert(Config.Validate(valid()).GetSnapshot().persistence==nil)
    end)
    suite:test("config all supported log thresholds", function()
        local ranks={DEBUG=1,INFO=2,WARN=3,ERROR=4}
        for minimum,rank in pairs(ranks) do
            local calls={}; local console={}
            for _,method in ipairs({"Log","Debug","Warn","Error"}) do
                console[method]=function() calls[#calls+1]=method end
            end
            local log=assert(Logger.new(console,"Test",minimum))
            for _,method in ipairs({"Debug","Info","Warn","Error"}) do assert(log[method]("probe")) end
            assert(#calls==5-rank)
        end
    end)
    suite:test("config failure keeps runtime FAILED and admission CLOSED without leaking values", function()
        local data=valid(); data.secret="PRIVATE_CONFIG_CANARY"
        local output={}; local console={}
        for _,method in ipairs({"Log","Debug","Warn","Error"}) do
            console[method]=function(_,line) output[#output+1]=line end
        end
        local f=files(data)
        local env={Server={GetValue=function()return 0 end,SetValue=function()end},Console=console,File=setmetatable({Exists=f.exists},{__call=function(_,p)return f.open(p)end})}
        env.Package={Subscribe=function()end,Require=function(name) if name=="PlayerIdentity.lua" then return assert(loadfile((arg[0]:match("^(.*[/\\])")or"./").."../src/imperium-core/Server/PlayerIdentity.lua"))() end; if name=="Session.lua" then return Session end; return ({["Config.lua"]=Config,["Logger.lua"]=Logger,["Runtime.lua"]=Runtime})[name] end,
            GetName=function()return "imperium-core"end, Export=function(_,value)env.IMPERIUM=value end}
        setmetatable(env,{__index=_G})
        assert(loadfile(server.."Index.lua","t",env))()
        assert(env.IMPERIUM.GetState()=="FAILED")
        assert(env.IMPERIUM.GetAdmission()=="CLOSED")
        assert(env.IMPERIUM.GetConfig()==nil)
        assert(not table.concat(output):find("PRIVATE_CONFIG_CANARY",1,true))
    end)
end