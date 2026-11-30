-- SPDX-License-Identifier: MPL-2.0
local dir=arg[0]:match("^(.*[/\\])") or "./"
local root=dir.."../src/imperium-core/Server/"
local Bridge=assert(loadfile(root.."PersistenceAuthorization.lua"))()
local Adapter=assert(loadfile(root.."PersistenceAdapter.lua"))()
local Session=assert(loadfile(root.."Session.lua"))()
local function setup()
 local h={state="RUNNING",generation="gen-1",calls=0,closed=0,notifications=0}
 h.sessions=Session.new(function()return h.state=="RUNNING"end,nil,1)
 h.player={};h.id=h.sessions.Spawn(h.player,"engine-account");h.sessions.Ready(h.player)
 h.grant={authenticated=true,sessionId=h.id,characterId="1",accountId="account-a",holderId="holder-a",fence="7",authorizationId="grant-1"}
 local deps={prepare=function(_,done)done("DURABLE")end,getRuntimeState=function()return h.state end,getGeneration=function()return h.generation end,
 getSession=function(id)return h.sessions.View.Get(id)end,
 resolveAuthorization=function()return h.grant end,
 connect=function()h.connects=(h.connects or 0)+1;return {SelectAsync=function(_,sql,cb,...)h.calls=h.calls+1;h.reply=cb;h.params=table.pack(...)end,Close=function()h.closed=h.closed+1 end}end,
 validatePayload=function(payload)if payload=="valid"then return '{"schema":1,"value":110}'end end,
 schedule=function(fn)h.timeout=fn;return 1 end,cancel=function()end}
 h.done=function(result)h.notifications=h.notifications+1;h.result=result end
 h.request=function()return {operationId="op-1",characterId="1",expectedVersion="1",payload="valid"}end
 return h,deps
end
return function(t)
 local function test(name,fn)t:test("authorization "..name,fn)end
 test("default bridge cannot mint scope",function()local lease,why=Bridge.new(Adapter).Open("E1:1","1");assert(not lease and why=="AUTHORIZATION_UNAVAILABLE")end)
 test("valid fake grant with real Session calls adapter",function()local h,d=setup();local b=Bridge.new(Adapter,d);local lease=assert(b.Open(h.id,"1"));lease.Submit(h.request(),h.done);assert(h.calls==1 and h.params[3]=="account-a" and h.params[4]=="holder-a" and h.params[5]=="7");h.reply({{status="COMMITTED"}});assert(h.result.status=="COMMITTED");b.Close()end)
 test("M2 identity and Ready alone do not authorize",function()local h,d=setup();d.resolveAuthorization=nil;local b=Bridge.new(Adapter,d);assert(not b.Open(h.id,"1") and h.calls==0)end)
 test("provider denial",function()local h,d=setup();h.grant=nil;assert(not Bridge.new(Adapter,d).Open(h.id,"1"))end)
 test("provider exception",function()local h,d=setup();d.resolveAuthorization=function()error("secret")end;assert(not Bridge.new(Adapter,d).Open(h.id,"1"))end)
 for _,field in ipairs({"authenticated","sessionId","characterId","accountId","holderId","fence","authorizationId"})do
  test("missing grant "..field,function()local h,d=setup();h.grant[field]=nil;assert(not Bridge.new(Adapter,d).Open(h.id,"1") and h.calls==0)end)
 end
 for field,value in pairs({authenticated=false,sessionId="E0:1",characterId="2",fence="0",accountId="",holderId="",authorizationId=""})do
  test("invalid grant "..field,function()local h,d=setup();h.grant[field]=value;assert(not Bridge.new(Adapter,d).Open(h.id,"1"))end)
 end
 test("wrong scoped character rejected before connect",function()local h,d=setup();local lease=assert(Bridge.new(Adapter,d).Open(h.id,"1"));local q=h.request();q.characterId="2";assert(lease.Submit(q,h.done).code=="AUTHORIZATION_REQUIRED" and h.calls==0 and not h.connects)end)
 test("client claims cannot be merged",function()local h,d=setup();local lease=assert(Bridge.new(Adapter,d).Open(h.id,"1"));local q=h.request();q.accountId="attacker";q.holderId="fake";q.fence="999";assert(lease.Submit(q,h.done).code=="INVALID_REQUEST" and h.calls==0)end)
 for _,field in ipairs({"accountId","holderId","fence","authorizationId"})do
  test("changed binding "..field.." retires old lease",function()local h,d=setup();local lease=assert(Bridge.new(Adapter,d).Open(h.id,"1"));local old=h.grant[field];h.grant[field]=field=="fence" and "8" or "new-value";assert(lease.Submit(h.request(),h.done).code=="AUTHORIZATION_REQUIRED" and h.calls==0);h.grant[field]=old;assert(lease.Submit(h.request(),h.done).code=="AUTHORIZATION_REQUIRED")end)
 end
 test("wrong account provider revocation suppresses callback",function()local h,d=setup();local lease=assert(Bridge.new(Adapter,d).Open(h.id,"1"));lease.Submit(h.request(),h.done);h.grant.accountId="different-account";h.reply({{status="COMMITTED"}});assert(h.notifications==0 and lease.GetOperation("op-1").status=="UNKNOWN")end)
 test("late callback after Destroy cannot authorize reconnect",function()local h,d=setup();local b=Bridge.new(Adapter,d);local lease=assert(b.Open(h.id,"1"));lease.Submit(h.request(),h.done);h.sessions.Destroy(h.player);local nextPlayer={};local nextId=h.sessions.Spawn(nextPlayer,"engine-account");h.sessions.Ready(nextPlayer);h.grant.sessionId=nextId;h.reply({{status="COMMITTED"}});assert(nextId~=h.id and h.notifications==0 and lease.GetOperation("op-1").status=="UNKNOWN");assert(not b.Open(h.id,"1"));assert(b.Open(nextId,"1"))end)
 test("generation change suppresses callback",function()local h,d=setup();local lease=assert(Bridge.new(Adapter,d).Open(h.id,"1"));lease.Submit(h.request(),h.done);h.generation="gen-2";h.reply({{status="COMMITTED"}});assert(h.notifications==0 and lease.GetOperation("op-1").status=="UNKNOWN")end)
 test("FAILED runtime closes authorization",function()local h,d=setup();local lease=assert(Bridge.new(Adapter,d).Open(h.id,"1"));h.state="FAILED";assert(lease.Submit(h.request(),h.done).code=="AUTHORIZATION_REQUIRED" and h.calls==0)end)
 test("Session unload makes pending UNKNOWN",function()local h,d=setup();local lease=assert(Bridge.new(Adapter,d).Open(h.id,"1"));lease.Submit(h.request(),h.done);h.sessions.Unload();h.reply({{status="COMMITTED"}});assert(h.notifications==0 and lease.GetOperation("op-1").status=="UNKNOWN")end)
 test("bridge Close invalidates all leases and closes resources",function()local h,d=setup();local b=Bridge.new(Adapter,d);local a=assert(b.Open(h.id,"1"));local c=assert(b.Open(h.id,"1"));a.Submit(h.request(),h.done);c.Submit(h.request(),h.done);assert(b.Close() and h.closed==2);assert(not b.Close());assert(not b.Open(h.id,"1"));assert(a.GetOperation("op-1").code=="ADAPTER_CLOSED" and a.Submit(h.request(),h.done).code=="ADAPTER_CLOSED");h.reply({{status="COMMITTED"}});assert(h.notifications==0)end)
 test("same operation ID uses existing state once",function()local h,d=setup();local lease=assert(Bridge.new(Adapter,d).Open(h.id,"1"));lease.Submit(h.request(),h.done);lease.Submit(h.request(),h.done);assert(h.calls==1);h.reply({{status="REPLAY"}});assert(h.result.status=="REPLAY")end)
 test("timeout retains UNKNOWN without repeat",function()local h,d=setup();local lease=assert(Bridge.new(Adapter,d).Open(h.id,"1"));lease.Submit(h.request(),h.done);h.timeout();h.reply({{status="COMMITTED"}});assert(h.notifications==1 and lease.GetOperation("op-1").code=="TIMEOUT");lease.Submit(h.request(),h.done);assert(h.calls==1)end)
 test("conflicting player cannot obtain lease or replace first owner",function()local h,d=setup();local b=Bridge.new(Adapter,d);assert(b.Open(h.id,"1"));local other={};local id=h.sessions.Spawn(other,"engine-account");h.sessions.Ready(other);h.grant.sessionId=id;assert(not b.Open(id,"1"));assert(h.sessions.View.Get(h.id).conflict==false);h.sessions.Destroy(h.player);assert(not b.Open(id,"1") and h.sessions.View.Get(id).state=="CONFLICT")end)
 test("reloaded adopted Player remains unproven",function()local h,d=setup();h.sessions.Unload();h.sessions=Session.new(function()return h.state=="RUNNING"end,nil,2);local id=h.sessions.AdoptExisting(h.player,"engine-account");h.grant.sessionId=id;assert(not Bridge.new(Adapter,d).Open(id,"1"))end)
 test("not Ready cannot acquire lease",function()local h,d=setup();local p={};local id=h.sessions.Spawn(p,"other-engine-account");h.grant.sessionId=id;assert(not Bridge.new(Adapter,d).Open(id,"1"))end)
 test("provider reentrant shutdown cannot mint lease",function()local h,d=setup();local b;d.resolveAuthorization=function()b.Close();return h.grant end;b=Bridge.new(Adapter,d);assert(not b.Open(h.id,"1") and h.calls==0)end)
 test("dependency mutation does not add authentication",function()local h,d=setup();d.resolveAuthorization=nil;local b=Bridge.new(Adapter,d);d.resolveAuthorization=function()return h.grant end;assert(not b.Open(h.id,"1"))end)
end
