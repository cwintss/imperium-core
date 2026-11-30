-- SPDX-License-Identifier: MPL-2.0
local dir=arg[0]:match("^(.*[/\\])") or "./"
local S=assert(loadfile(dir.."../src/imperium-core/Server/Session.lua"))()
local function new()return S.new(function()return true end)end
return function(suite)
    suite:test("D5 first attempt is deferred not network accepted",function()
        local s=new();local decision,code=s.DecideConnection("engine");assert(decision=="DEFER" and code=="PLAYER_REQUIRED")
        assert(s.View.Count()==0);local id=s.Spawn({},"engine");assert(not s.View.Get(id).conflict)
    end)
    suite:test("D5 active owner survives rejected duplicate decision and Spawn",function()
        local s=new();local a,b={},{};local id=s.Spawn(a,"engine");assert(s.Ready(a))
        assert(s.DecideConnection("engine")=="REJECT");local second=s.Spawn(b,"engine")
        assert(s.View.Get(id).client_ready and s.View.Get(second).conflict and not s.Ready(b))
    end)
    suite:test("D5 overlapping pre-Spawn attempts never receive an acceptance",function()
        local s=new();for i=1,100 do assert(s.DecideConnection("engine")=="DEFER")end
        local owner=s.Spawn({},"engine");for i=1,50 do local id=s.Spawn({},"engine");assert(s.View.Get(id).conflict)end
        assert(not s.View.Get(owner).conflict and s.DecideConnection("engine")=="REJECT")
    end)
    suite:test("D5 unresolved conflict reservation blocks takeover after owner leaves",function()
        local s=new();local a,b,c={},{},{};s.Spawn(a,"engine");s.Spawn(b,"engine");s.Destroy(a)
        assert(s.DecideConnection("engine")=="REJECT");local id=s.Spawn(c,"engine");assert(s.View.Get(id).conflict)
        s.Destroy(b);assert(s.DecideConnection("engine")=="REJECT");s.Destroy(c);assert(s.DecideConnection("engine")=="DEFER")
    end)
    suite:test("D5 delayed cleanup cannot release new owner's reservation",function()
        local s=new();local a,b={},{};s.Spawn(a,"engine");s.Destroy(a);local id=s.Spawn(b,"engine")
        s.Destroy(a);s.Disconnect();assert(s.DecideConnection("engine")=="REJECT" and s.View.Get(id))
    end)
    suite:test("D5 duplicate same Player does not inflate reservations",function()
        local s=new();local p={};s.Spawn(p,"engine");for i=1,20 do s.Spawn(p,"engine")end
        s.Destroy(p);assert(s.DecideConnection("engine")=="DEFER")
    end)
    suite:test("D5 missing Destroy remains reserved without timeout",function()
        local s=new();s.Spawn({},"engine");for i=1,100 do s.Disconnect()end;collectgarbage("collect")
        assert(s.DecideConnection("engine")=="REJECT")
    end)
    suite:test("D5 invalid account never allocates a reservation",function()
        local s=new();for _,id in ipairs({false,1,{},"",string.rep("a",257)})do local d,c=s.DecideConnection(id);assert(d=="REJECT" and c=="INVALID_ENGINE_ACCOUNT")end
        assert(s.View.Count()==0 and s.DecideConnection("engine")=="DEFER")
    end)
    suite:test("D5 disabled runtime rejects policy queries and unload retires decisions",function()
        local active=false;local s=S.new(function()return active end);local d,c=s.DecideConnection("e");assert(d=="REJECT" and c=="SESSION_UNAVAILABLE")
        active=true;s.Spawn({},"e");s.Unload();assert(s.DecideConnection("e")=="REJECT");assert(new().DecideConnection("e")=="DEFER")
    end)
    suite:test("D5 PlayerConnect callback returns no deprecated refusal and calls no kick",function()
        local s=new();local events={};local server={Subscribe=function(n,f)events[n]=f end,KickByAccountID=function()error("unsafe")end,BanByAccountID=function()error("unsafe")end}
        S.Bind(s,server,{Subscribe=function(n,f)events[n]=f end,GetAll=function()return {}end})
        local p={GetAccountID=function()return "engine"end,Kick=function()error("not enabled")end}
        events.Spawn(p);assert(events.PlayerConnect("private ip","engine")==nil)
        events.PlayerDisconnect("private ip","engine");assert(s.View.Count()==1)
    end)
end