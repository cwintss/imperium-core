-- SPDX-License-Identifier: MPL-2.0
local dir=arg[0]:match("^(.*[/\\])") or "./"
local server=dir.."../src/imperium-core/Server/"
local Runtime=assert(loadfile(server.."Runtime.lua"))()
local Logger=assert(loadfile(server.."Logger.lua"))()
local Config=assert(loadfile(server.."Config.lua"))()
return function(suite)
    suite:test("facade rejects replacement deletion and new fields",function()
        local f=Runtime.new({}).GetFacade()
        local original=f.GetAdmission
        for _,name in ipairs({"GetState","GetAdmission","GetPersistenceState","GetLogger","GetConfig","new"}) do
            assert(not pcall(function()f[name]=function()return "OPEN"end end))
            assert(not pcall(function()f[name]=nil end))
        end
        assert(f.GetAdmission==original and f.GetAdmission()=="CLOSED")
    end)
    suite:test("facade preserves iteration without exposing backing table",function()
        local f=Runtime.new({}).GetFacade();local names={}
        for name,value in pairs(f) do assert(type(value)=="function");names[#names+1]=name end
        table.sort(names)
        -- M7 adds GetCharacters; the exact public surface is pinned here.
        assert(table.concat(names,",")=="GetAdmission,GetCharacters,GetConfig,GetLogger,GetPersistenceState,GetSessions,GetState",table.concat(names,","))
        local _,state=pairs(f);assert(state==nil)
        assert(not pcall(setmetatable,f,{}))
    end)
    suite:test("all secret key families redact without mutating inputs",function()
        local output;local console={}
        for _,name in ipairs({"Log","Warn","Error","Debug"})do console[name]=function(_,line)output=line end end
        local log=assert(Logger.new(console,"Redaction"))
        for _,key in ipairs({"password","passwd","pwd","token","secret","credential","api_key",
            "authorization","cookie","private_key","access_key","db_pass","dsn","webhook_url",
            "auth","connection_string","bearer","jwt","session_id","private"}) do
            local fields={[key]="AUDIT_SECRET_VALUE"};assert(log.Info("static event",fields))
            assert(output:find("[REDACTED]",1,true) and not output:find("AUDIT_SECRET_VALUE",1,true),key)
            assert(fields[key]=="AUDIT_SECRET_VALUE")
        end
    end)
    suite:test("free text remains outside redaction contract",function()
        local output; local c={};for _,name in ipairs({"Log","Warn","Error","Debug"})do c[name]=function(_,line)output=line end end
        assert(Logger.new(c,"Test").Info("PUBLIC_TEXT_MARKER"))
        assert(output:find("PUBLIC_TEXT_MARKER",1,true))
    end)
    suite:test("Index export collision preserves foreign facade and avoids startup",function()
        local foreign={GetAdmission=function()return "FOREIGN"end};local exports,starts=0,0
        local env={IMPERIUM=foreign,Package={Require=function(name)
            if name=="Runtime.lua" then return {new=function()return {GetFacade=function()return {}end,Start=function()starts=starts+1 end}end} end
            return {}
        end,Export=function()exports=exports+1 end}}
        setmetatable(env,{__index=_G})
        assert(not pcall(assert(loadfile(server.."Index.lua","t",env))))
        assert(env.IMPERIUM==foreign and exports==0 and starts==0)
    end)
    for _,mode in ipairs({"json_nil","json_throw","status_throw","close_throw"})do
        suite:test("Config closes exactly once on "..mode,function()
            local closes=0
            local f={exists=function()return true end,open=function()return {
                ReadJSON=function()if mode=="json_throw"then error("PRIVATE")end;if mode=="json_nil"then return nil end;return {}end,
                HasFailed=function()if mode=="status_throw"then error("PRIVATE")end;return false end,
                Close=function()closes=closes+1;if mode=="close_throw"then error("PRIVATE")end end}end}
            local cfg,code=Config.Load(f,"fixed.json")
            assert(cfg==nil and closes==1)
            assert(code==((mode=="json_nil"or mode=="json_throw")and "CONFIG_JSON_INVALID"or "CONFIG_READ_FAILED"))
        end)
    end
end