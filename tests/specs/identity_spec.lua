-- SPDX-License-Identifier: MPL-2.0
local dir=arg[0]:match("^(.*[/\\])")or"./";local root=dir.."../src/imperium-core/Server/"
local Identity=assert(loadfile(root.."PlayerIdentity.lua"))();local Session=assert(loadfile(root.."Session.lua"))()
local Bridge=assert(loadfile(root.."PersistenceAuthorization.lua"))();local Adapter=assert(loadfile(root.."PersistenceAdapter.lua"))()
local function setup(ownership,existing)
 local h={state="RUNNING",generation="E1",inventory=existing or {},calls=0,notify=0,revoked={}}
 local events={};local function api(prefix)
  return {Subscribe=function(name,fn)local k=prefix..name;events[k]=events[k]or{};table.insert(events[k],fn)end,
  Unsubscribe=function(name,fn)local list=events[prefix..name]or{};for i=#list,1,-1 do if list[i]==fn then table.remove(list,i)end end end}
 end
 h.server=api("server:");h.player=api("player:");h.player.GetAll=function()return h.inventory end
 h.sessions=Session.new(function()return h.state=="RUNNING"end,nil,1);Session.Bind(h.sessions,h.server,h.player)
 h.identity=Identity.Bind(h.sessions,h.server,h.player,{getRuntimeState=function()return h.state end,getGeneration=function()return h.generation end,
  onIdentityRevoked=function(session)h.revoked[#h.revoked+1]=session end},ownership)
 function h.emit(kind,name,...)local list=events[kind..":"..name]or{};local copy={table.unpack(list)};for _,fn in ipairs(copy)do fn(...)end end
 function h.spawn(account)local p={GetAccountID=function()return account end};h.inventory[#h.inventory+1]=p;h.emit("player","Spawn",p);return p,h.sessions.ResolveEnginePlayer(p,account)end
 function h.ready(p)h.emit("player","Ready",p)end
 function h.destroy(p)h.emit("player","Destroy",p);for i=#h.inventory,1,-1 do if h.inventory[i]==p then table.remove(h.inventory,i)end end end
 function h.bridge()
  return Bridge.new(Adapter,{getRuntimeState=function()return h.state end,getGeneration=function()return h.generation end,getSession=h.sessions.View.Get,resolveAuthorization=h.identity.ResolveAuthorization,
  connect=function()return {SelectAsync=function(_,sql,done,...)h.calls=h.calls+1;h.reply=done;h.params=table.pack(...)end,Close=function()end}end,
  prepare=function(_,done)done("DURABLE")end,validatePayload=function()return '{"schema":1,"value":110}'end,schedule=function(fn)h.timeout=fn;return 1 end,cancel=function()end})
 end
 return h
end
local function owner(context,id)
 if context.engineAccountId~="engine-a"or id~="1"then return nil end
 return {accountId="imperium-account",sessionId=context.sessionId,holderId=context.holderId,characterId=id,fence="7",authorizationId="grant-1"}
end
local function request()return {operationId="op",characterId="1",expectedVersion="1",payload={}}end
return function(t)
 local function test(n,fn)t:test("identity "..n,fn)end
 test("native inventory plus server getter binds exact Session",function()local h=setup();local p,s=h.spawn("engine-a");h.ready(p);local x=assert(h.identity.GetStatus(s.id));assert(x.source=="NATIVE_PLAYER"and x.ready and x.engineAccountId==nil and x.characterAuthorization=="NOT_CONFIGURED")end)
 test("engine identity alone never grants character",function()local h=setup();local p,s=h.spawn("engine-a");h.ready(p);assert(h.identity.ResolveAuthorization(s.id,"1")==nil and not h.bridge().Open(s.id,"1"))end)
 test("trusted fake ownership supplies application account separately",function()local h=setup(owner);local p,s=h.spawn("engine-a");h.ready(p);local lease=assert(h.bridge().Open(s.id,"1"));lease.Submit(request(),function()end);assert(h.calls==1 and h.params[3]=="imperium-account"and h.params[4]:find("native%-E1%-")and h.params[3]~="engine-a")end)
 test("client table outside inventory cannot bind",function()local h=setup(owner);local p={GetAccountID=function()return "engine-a"end};h.emit("player","Spawn",p);h.ready(p);local s=h.sessions.ResolveEnginePlayer(p,"engine-a");assert(s and not h.identity.GetStatus(s.id)and not h.bridge().Open(s.id,"1"))end)
 test("Ready without Spawn is not native identity",function()local h=setup(owner);local p={GetAccountID=function()return "engine-a"end};h.inventory={p};local id=h.sessions.Spawn(p,"engine-a");h.ready(p);assert(not h.identity.GetStatus(id)and not h.bridge().Open(id,"1"))end)
 for _,bad in ipairs({"",string.rep("x",257),"bad\nidentity"})do test("invalid getter value "..#bad,function()local h=setup();local p=h.spawn(bad);h.ready(p);assert(h.identity.GetStatus("E1:1")==nil)end)end
 test("getter error fails closed",function()local h=setup();local p={GetAccountID=function()error("private")end};h.inventory={p};h.emit("player","Spawn",p);assert(h.identity.GetStatus("E1:1")==nil)end)
 test("wrong Session cannot resolve",function()local h=setup(owner);local p=h.spawn("engine-a");h.ready(p);assert(not h.bridge().Open("E9:9","1"))end)
 test("wrong engine account has no app ownership",function()local h=setup(owner);local p,s=h.spawn("engine-b");h.ready(p);assert(not h.bridge().Open(s.id,"1"))end)
 test("unauthorized character denied",function()local h=setup(owner);local p,s=h.spawn("engine-a");h.ready(p);assert(not h.bridge().Open(s.id,"2")and h.calls==0)end)
 for _,field in ipairs({"holderId","sessionId","characterId","accountId","fence","authorizationId"})do test("wrong ownership "..field,function()local h=setup(function(c,id)local g=owner(c,id);g[field]=field=="fence"and"0"or"";return g end);local p,s=h.spawn("engine-a");h.ready(p);assert(not h.bridge().Open(s.id,"1"))end)end
 test("changed native getter invalidates binding",function()local h=setup(owner);local p,s=h.spawn("engine-a");h.ready(p);local lease=assert(h.bridge().Open(s.id,"1"));p.GetAccountID=function()return "engine-b"end;assert(lease.Submit(request(),function()end).code=="AUTHORIZATION_REQUIRED"and h.calls==0)end)
 test("old generation callback cannot update",function()local h=setup(owner);local p,s=h.spawn("engine-a");h.ready(p);local lease=assert(h.bridge().Open(s.id,"1"));lease.Submit(request(),function()h.notify=h.notify+1 end);h.generation="E2";h.reply({{status="COMMITTED"}});assert(h.notify==0 and lease.GetOperation("op").status=="UNKNOWN")end)
 test("Destroy revokes old callback and reconnect gets new holder",function()local h=setup(owner);local p,s=h.spawn("engine-a");h.ready(p);local old=assert(h.identity.ResolveAuthorization(s.id,"1"));local lease=assert(h.bridge().Open(s.id,"1"));lease.Submit(request(),function()h.notify=h.notify+1 end);h.destroy(p);h.reply({{status="COMMITTED"}});local q,new=h.spawn("engine-a");h.ready(q);local now=assert(h.identity.ResolveAuthorization(new.id,"1"));assert(new.id~=s.id and now.holderId~=old.holderId and not h.identity.GetStatus(s.id)and h.notify==0)end)
 test("duplicate disconnect before Spawn keeps the first holder and in-flight authorization",function()
  local h=setup(owner);local p,s=h.spawn("engine-a");h.ready(p)
  local before=assert(h.identity.ResolveTrustedBinding(s.id))
  local lease=assert(h.bridge().Open(s.id,"1"))
  lease.Submit(request(),function()h.notify=h.notify+1 end)
  h.emit("server","PlayerConnect","unused-ip","engine-a")
  h.emit("server","PlayerDisconnect","unused-ip","engine-a")
  local after=assert(h.identity.ResolveTrustedBinding(s.id))
  assert(after.holderId==before.holderId and #h.revoked==0 and h.sessions.View.Count()==1)
  h.reply({{status="COMMITTED"}})
  assert(h.notify==1 and lease.GetOperation("op").status=="COMMITTED")
 end)
 test("early disconnect creates no identity or Session",function()local h=setup(owner);h.emit("server","PlayerConnect","unused-ip","engine-a");h.emit("server","PlayerDisconnect","unused-ip","engine-a");assert(h.sessions.View.Count()==0 and not h.identity.GetStatus("E1:1"))end)
 test("late disconnect never revokes the exact replacement Session",function()
  local h=setup(owner);local p,prior=h.spawn("engine-a");h.ready(p)
  assert(h.identity.ResolveTrustedBinding(prior.id));h.destroy(p)
  local q,s=h.spawn("engine-a");h.ready(q)
  h.emit("server","PlayerDisconnect","unused-ip","engine-a");h.destroy(p)
  assert(h.sessions.View.Get(s.id) and h.identity.ResolveTrustedBinding(s.id))
  assert(#h.revoked==1 and h.revoked[1]==prior.id)
 end)
 test("missing exact Player fails closed without releasing its reservation",function()
  local h=setup(owner);local p,s=h.spawn("engine-a");h.ready(p)
  assert(h.identity.ResolveTrustedBinding(s.id))
  h.inventory={};h.emit("server","PlayerDisconnect","unused-ip","engine-a")
  assert(not h.identity.ResolveTrustedBinding(s.id) and h.revoked[1]==s.id)
  local decision,reason=h.sessions.DecideConnection("engine-a")
  assert(decision=="REJECT" and reason=="DUPLICATE_SESSION")
 end)
 test("D5 first holder retained and conflict never promoted",function()local h=setup(owner);local p,s=h.spawn("engine-a");h.ready(p);local q=h.spawn("engine-a");h.ready(q);assert(h.identity.GetStatus(s.id)and h.sessions.View.GetDiagnostics().conflicts==1);h.destroy(p);assert(not h.sessions.ResolveEnginePlayer(q,"engine-a")and h.sessions.View.GetDiagnostics().conflicts==1)end)
 test("reload inventory cannot choose a previous owner",function()local p={GetAccountID=function()return "engine-a"end};local h=setup(owner,{p});h.ready(p);assert(h.sessions.View.GetDiagnostics().conflicts==1 and not h.identity.GetStatus("E1:1"))end)
 test("identity Close invalidates old handle and subscriptions",function()local h=setup(owner);local p,s=h.spawn("engine-a");h.ready(p);assert(h.identity.Close()and not h.identity.Close());assert(not h.identity.GetStatus(s.id));local q=h.spawn("other");h.ready(q);assert(not h.identity.GetStatus("E1:2"))end)
 test("Session unload denies identity",function()local h=setup(owner);local p,s=h.spawn("engine-a");h.ready(p);h.sessions.Unload();assert(not h.identity.GetStatus(s.id))end)
 test("FAILED runtime denies identity",function()local h=setup(owner);local p,s=h.spawn("engine-a");h.ready(p);h.state="FAILED";assert(not h.identity.GetStatus(s.id))end)
 test("ownership exception cannot authenticate",function()local h=setup(function()error("secret")end);local p,s=h.spawn("engine-a");h.ready(p);assert(not h.bridge().Open(s.id,"1"))end)
 test("client claims never accepted as ownership parameter",function()local h=setup();local p,s=h.spawn("engine-a");h.ready(p);assert(not h.identity.ResolveAuthorization(s.id,"1",{accountId="fake",holderId="fake",fence="999"}))end)
 test("identity source reassignment cannot reuse Session binding",function()local h=setup(owner);local p,s=h.spawn("engine-a");h.ready(p);assert(h.identity.GetStatus(s.id));h.sessions.Destroy(p);local lease,why=h.bridge().Open(s.id,"1");assert(not lease and why=="AUTHORIZATION_REQUIRED")end)
end
