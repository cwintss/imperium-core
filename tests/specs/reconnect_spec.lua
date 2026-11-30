-- SPDX-License-Identifier: MPL-2.0
local dir=arg[0]:match("^(.*[/\\])") or "./"
local source=dir.."../src/imperium-core/Server/Session.lua"
local S=assert(loadfile(source))()
local function new()return S.new(function()return true end)end
return function(suite)
    suite:test("identity survives GC without reusing old IDs",function()
        local seen={}
        for i=1,1000 do local s=new();local id=s.Spawn({},"engine");assert(not seen[id]);seen[id]=true;s.Unload();s=nil;collectgarbage("collect")end
    end)
    suite:test("native epoch survives module reload without DB or client sync",function()
        local values={};local server={GetValue=function(k,f)return values[k] or f end,SetValue=function(k,v,sync)assert(sync==false);values[k]=v end}
        local first=S.new(function()return true end,nil,S.ReserveEpoch(server));local old=first.Spawn({},"engine");first.Unload()
        local reloaded=assert(loadfile(source))();local second=reloaded.new(function()return true end,nil,reloaded.ReserveEpoch(server))
        local current=second.Spawn({},"engine");assert(old~=current and second.View.Get(old)==nil and second.View.Get(current))
    end)
    suite:test("invalid native epoch fails closed without overwriting it",function()
        for _,value in ipairs({"1",-1,0.5,math.huge,9007199254740991}) do
            local writes=0;assert(not pcall(S.ReserveEpoch,{GetValue=function()return value end,SetValue=function()writes=writes+1 end}));assert(writes==0)
        end
    end)
    suite:test("rapid reconnect rejects late cleanup and Ready of old Players",function()
        local s=new();local previous
        for i=1,100 do
            local p={};local id=s.Spawn(p,"engine");assert(id and s.Ready(p))
            if previous then s.Destroy(previous);s.Disconnect();assert(not s.Ready(previous));assert(s.View.Get(id).client_ready)end
            s.Destroy(p);previous=p
        end
        assert(s.View.Count()==0)
    end)
    suite:test("Destroy absence keeps slot reserved even after disconnect storm",function()
        local s=new();local a,b={},{};local id=s.Spawn(a,"engine")
        for i=1,100 do assert(s.Disconnect())end
        local other,code=s.Spawn(b,"engine");assert(code=="ACCOUNT_CONFLICT" and s.View.Get(id) and s.View.Get(other).conflict)
        assert(not s.Ready(b));s.Unload();assert(s.View.Count()==nil)
    end)
    suite:test("destroying a conflict cannot release the active account slot",function()
        local s=new();local a,b,c={},{},{};local owner=s.Spawn(a,"engine");s.Spawn(b,"engine");s.Destroy(b)
        local third,code=s.Spawn(c,"engine");assert(code=="ACCOUNT_CONFLICT" and s.View.Get(third).conflict and s.View.Get(owner))
    end)
    suite:test("different engine account IDs do not falsely conflict",function()
        local s=new();local a=s.Spawn({},"engine-a");local b=s.Spawn({},"engine-b");assert(not s.View.Get(a).conflict and not s.View.Get(b).conflict)
    end)
    suite:test("duplicate same Player is not a second account connection",function()
        local s=new();local p={};local id=s.Spawn(p,"engine");for i=1,10 do assert(s.Spawn(p,"engine")==id)end
        assert(s.View.Count()==1 and not s.View.Get(id).conflict)
    end)
    suite:test("same Player changing engine identity is rejected without stealing slots",function()
        local s=new();local p={};local old=s.Spawn(p,"engine-a");local id,code=s.Spawn(p,"engine-b")
        assert(id==nil and code=="IDENTITY_MISMATCH" and s.View.Count()==1)
        local b=s.Spawn({},"engine-b");assert(not s.View.Get(b).conflict and s.View.Get(old))
    end)
    suite:test("invalid connection keys never alias valid Player records",function()
        local s=new();local p={};local id=s.Spawn(p,"engine");for _,key in ipairs({false,0,"player"})do assert(s.Spawn(key,"engine")==nil and not s.Ready(key) and not s.Destroy(key))end
        assert(s.View.Get(id) and s.View.Count()==1)
    end)
    suite:test("closed foreign and malformed session IDs cannot access current connection",function()
        local first=new();local old=first.Spawn({},"a");first.Unload();local second=new();local id=second.Spawn({},"a")
        assert(second.View.Get(old)==nil and second.View.Get("E-1:0")==nil and second.View.Get(id))
    end)
    suite:test("engine identity stays separate from future persistent account",function()
        local s=new();local id=s.Spawn({},"engine");local row=s.View.Get(id)
        assert(row.account_id==nil and row.engine_account_id==nil and row.authenticated==nil and row.state=="IDENTIFIED")
    end)
end