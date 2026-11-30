-- SPDX-License-Identifier: MPL-2.0
local dir=arg[0]:match("^(.*[/\\])")or"./";local root=dir.."../src/imperium-core/Server/"
local function module(name)return assert(loadfile(root..name..".lua"))()end
local Ownership,Identity,Session,Bridge,Adapter=module("CharacterOwnership"),module("PlayerIdentity"),module("Session"),module("PersistenceAuthorization"),module("PersistenceAdapter")
local function setup()
 local h={state="RUNNING",generation="E1",inventory={},events={},calls=0,notify=0,closed=0,canceled=0}
 local function api(prefix)return {Subscribe=function(n,f)local k=prefix..n;h.events[k]=h.events[k]or{};table.insert(h.events[k],f)end,Unsubscribe=function()end}end
 h.server=api("s");h.player=api("p");h.player.GetAll=function()return h.inventory end
 h.sessions=Session.new(function()return h.state=="RUNNING"end,nil,1);Session.Bind(h.sessions,h.server,h.player)
 h.identity=Identity.Bind(h.sessions,h.server,h.player,{getRuntimeState=function()return h.state end,getGeneration=function()return h.generation end})
 function h.emit(prefix,n,...)for _,f in ipairs(h.events[prefix..n]or{})do f(...)end end
 function h.spawn(account)local p={GetAccountID=function()return account end};table.insert(h.inventory,p);h.emit("p","Spawn",p);h.emit("p","Ready",p);return p,h.sessions.ResolveEnginePlayer(p,account)end
 h.p,h.s=h.spawn("engine-a")
 local binding=h.identity.ResolveTrustedBinding(h.s.id)
 h.row={account_id="acct-a",character_id="1",character_version="1",ownership_version="1",lifecycle="ACTIVE",lease_state="HELD",session_id=h.s.id,holder_id=binding.holderId,generation="E1",fence="7",authorization_id="grant-1"}
 h.rows={h.row}
 function h.select(sql,a,b)
  assert(not sql:find(a,1,true)and sql:find("CAST(:0 AS text)",1,true)and a=="engine-a"and b=="1")
  h.calls=h.calls+1;if h.onSelect then h.onSelect()end;return h.rows,h.err
 end
 h.db={Select=function(_,...)return h.select(...)end,SelectAsync=function(_,sql,done,a,b)h.select(sql,a,b);h.reply=done;if not h.defer then done(h.rows,h.err)end end,Close=function()h.closed=h.closed+1 end}
 h.deps={validateActivation=function()return true end,resolveIdentity=h.identity.ResolveTrustedBinding,connect=function()return h.db end,schedule=function(f)h.timeout=f;return 1 end,cancel=function()h.canceled=h.canceled+1 end}
 h.service=Ownership.new(h.deps)
 function h.check()h.value=nil;h.code=nil;h.service.Check(h.s.id,"1",function(v,c)h.notify=h.notify+1;h.value=v;h.code=c end)end
 function h.bridge()
  return Bridge.new(Adapter,{getRuntimeState=function()return h.state end,getGeneration=function()return h.generation end,getSession=h.sessions.View.Get,resolveAuthorization=h.service.ResolveAuthorization,
   connect=function()error("LIVE_WRITE_DISABLED")end,prepare=function()error("LIVE_WRITE_DISABLED")end,validatePayload=function()return nil end,schedule=h.deps.schedule,cancel=h.deps.cancel})
 end
 return h
end
return function(t)
 local function test(n,f)t:test("character ownership "..n,f)end
 test("internal native source is copied and not a client claim",function()local h=setup();local a=h.identity.ResolveTrustedBinding(h.s.id);a.engineAccountId="spoof";assert(h.identity.ResolveTrustedBinding(h.s.id).engineAccountId=="engine-a");assert(not h.identity.ResolveTrustedBinding({engineAccountId="engine-a"}))end)
 test("correct owner read and separately verified writer",function()local h=setup();h.check();assert(h.value.access=="READ"and h.value.writeAuthorized and h.value.accountId=="acct-a"and h.calls==1);assert(h.service.ResolveAuthorization(h.s.id,"1").authenticated)end)
 test("read alone never creates a writer",function()local h=setup();h.row.lease_state=nil;h.check();assert(h.value and not h.value.writeAuthorized);assert(not h.bridge().Open(h.s.id,"1"))end)
 test("Bridge consumes authoritative provider without API change",function()local h=setup();local lease=assert(h.bridge().Open(h.s.id,"1"));assert(lease.Submit and h.calls==1)end)
 test("extra client claims ignored; native binding controls parameters",function()local h=setup();assert(h.service.ResolveAuthorization(h.s.id,"1",{accountId="evil",holderId="evil"}).accountId=="acct-a")end)
 test("caller cannot pass identity table",function()local h=setup();assert(not h.service.ResolveAuthorization({sessionId=h.s.id,engineAccountId="engine-a"},"1")and h.calls==0)end)
 test("other or absent character indistinguishably denied",function()local h=setup();h.rows={};h.check();assert(not h.value and h.code=="ACCESS_DENIED");assert(not h.service.ResolveAuthorization(h.s.id,"1"))end)
 for _,char in ipairs({"0","-1","", "9223372036854775808",1,false})do test("invalid character "..tostring(char),function()local h=setup();assert(not h.service.ResolveAuthorization(h.s.id,char)and h.calls==0)end)end
 test("nil character rejected",function()local h=setup();assert(not h.service.ResolveAuthorization(h.s.id,nil)and h.calls==0)end)
 for _,field in ipairs({"session_id","holder_id","generation","fence","authorization_id"})do test("old or invalid writer "..field,function()local h=setup();h.row[field]=field=="fence"and"0"or(field=="authorization_id"and""or"old");h.check();assert(h.value and not h.value.writeAuthorized);assert(not h.service.ResolveAuthorization(h.s.id,"1"))end)end
 for _,field in ipairs({"character_id","account_id","character_version","ownership_version","lifecycle"})do test("invalid authoritative row "..field,function()local h=setup();h.row[field]="";h.check();assert(not h.value and h.code=="INVALID_DB_RESULT")end)end
 test("multiple rows never authorize",function()local h=setup();h.rows={h.row,h.row};assert(not h.service.ResolveAuthorization(h.s.id,"1"))end)
 test("NULL DB response is not absence",function()local h=setup();h.rows=nil;h.check();assert(h.code=="INVALID_DB_RESULT")end)
 test("query error is not absence",function()local h=setup();h.err="PRIVATE_DB_ERROR";h.check();assert(h.code=="DB_UNAVAILABLE"and not h.value)end)
 test("no error detail leak",function()local h=setup();h.db.SelectAsync=function()error("private-secret")end;h.check();assert(h.code=="DB_UNAVAILABLE")end)
 test("every Bridge validation rereads DB; no grant cache",function()local h=setup();assert(h.service.ResolveAuthorization(h.s.id,"1"));h.rows={};assert(not h.service.ResolveAuthorization(h.s.id,"1")and h.calls==2)end)
 test("changed ownership after lease open denies Submit",function()local h=setup();local lease=assert(h.bridge().Open(h.s.id,"1"));h.rows={};local r=lease.Submit({operationId="op",characterId="1",expectedVersion="1",payload={}},function()end);assert(r.code=="AUTHORIZATION_REQUIRED")end)
 test("ambiguous disconnect preserves ownership; exact Destroy invalidates it",function()
  local h=setup();h.emit("s","PlayerDisconnect",nil,"engine-a")
  assert(h.service.ResolveAuthorization(h.s.id,"1") and h.calls==1)
  h.emit("p","Destroy",h.p)
  assert(not h.service.ResolveAuthorization(h.s.id,"1") and h.calls==1)
 end)
 test("Destroy reconnect does not reuse old Session or holder",function()local h=setup();h.emit("p","Destroy",h.p);local _,s=h.spawn("engine-a");assert(s.id~=h.s.id);assert(not h.service.ResolveAuthorization(h.s.id,"1"));assert(not h.service.ResolveAuthorization(s.id,"1"))end)
 test("generation change during synchronous query denies",function()local h=setup();h.onSelect=function()h.generation="E2"end;assert(not h.service.ResolveAuthorization(h.s.id,"1"))end)
 test("generation change before async callback suppresses consumer",function()local h=setup();h.defer=true;h.check();h.generation="E2";h.reply(h.rows);assert(h.notify==0)end)
 test("identity Close suppresses callback",function()local h=setup();h.defer=true;h.check();h.identity.Close();h.reply(h.rows);assert(h.notify==0)end)
 test("FAILED runtime denies without DB query",function()local h=setup();h.state="FAILED";assert(not h.service.ResolveAuthorization(h.s.id,"1")and h.calls==0)end)
 test("D5 conflicting Player never gets identity binding",function()local h=setup();local q=h.spawn("engine-a");assert(h.sessions.View.GetDiagnostics().conflicts==1 and not h.identity.ResolveTrustedBinding("E1:2"));h.emit("p","Destroy",h.p);assert(not h.sessions.ResolveEnginePlayer(q,"engine-a"))end)
 test("timeout is failure to read not terminal receipt result",function()local h=setup();h.defer=true;h.check();h.timeout();assert(h.code=="DB_UNAVAILABLE"and h.notify==1);h.reply(h.rows);assert(h.notify==1)end)
 test("duplicate callback ignored",function()local h=setup();h.defer=true;h.check();h.reply(h.rows);h.reply(h.rows);assert(h.notify==1)end)
 test("cleanup closes only owned handle; no late callback",function()local h=setup();h.defer=true;h.check();assert(h.service.Close()and not h.service.Close());h.reply(h.rows);assert(h.notify==0 and h.closed==1 and h.canceled==1)end)
 test("missing composition fails closed",function()local service=Ownership.new();local code;assert(not service.Check("s","1",function(_,e)code=e end)and code=="NOT_CONFIGURED"and not service.ResolveAuthorization("s","1"))end)
 test("matching DB strings without durable activation proof are read only",function()local h=setup();h.deps.validateActivation=nil;local service=Ownership.new(h.deps);local value;service.Check(h.s.id,"1",function(v)value=v end);assert(value and not value.writeAuthorized and not service.ResolveAuthorization(h.s.id,"1"))end)
 test("activation proof errors fail closed",function()local h=setup();h.deps.validateActivation=function()error("private")end;assert(not Ownership.new(h.deps).ResolveAuthorization(h.s.id,"1"))end)
 test("activation reentrancy cannot outlive native generation",function()local h=setup();h.deps.validateActivation=function()h.generation="E2";return true end;assert(not Ownership.new(h.deps).ResolveAuthorization(h.s.id,"1"))end)
 test("no live write route exported",function()local h=setup();assert(h.service.Submit==nil and h.service.Transfer==nil and h.service.CreateCharacter==nil)end)
end
