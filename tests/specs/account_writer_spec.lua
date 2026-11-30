-- SPDX-License-Identifier: MPL-2.0
local dir=arg[0]:match("^(.*[/\\])")or"./";local root=dir.."../src/imperium-core/Server/"
local function module(n)return assert(loadfile(root..n..".lua"))()end
local Writer,Identity,Session,Ownership,Bridge,Adapter,Journal=module("AccountWriter"),module("PlayerIdentity"),module("Session"),module("CharacterOwnership"),module("PersistenceAuthorization"),module("PersistenceAdapter"),module("PersistenceJournal")
local runtime="11111111-1111-4111-8111-111111111111"
local proof="22222222-2222-4222-8222-222222222222"
local activation="33333333-3333-4333-8333-333333333333"
local function setup(delayReady)
 local h={state="RUNNING",generation="E1",events={},inventory={},queries={},async={},notify=0,valid=true,dbClosed=0}
 local function api(prefix)return {Subscribe=function(n,f)local k=prefix..n;h.events[k]=h.events[k]or{};table.insert(h.events[k],f)end,Unsubscribe=function()end}end
 h.server=api("s");h.player=api("p");h.player.GetAll=function()return h.inventory end
 h.sessions=Session.new(function()return h.state=="RUNNING"end,nil,1);Session.Bind(h.sessions,h.server,h.player)
 h.identity=Identity.Bind(h.sessions,h.server,h.player,{getRuntimeState=function()return h.state end,getGeneration=function()return h.generation end,onIdentityRevoked=function(s)if h.writer then h.writer.Revoke(s)end end})
 function h.emit(prefix,n,...)for _,f in ipairs(h.events[prefix..n]or{})do f(...)end end
 function h.spawn(account,delay)
  local p={GetAccountID=function()return account end};table.insert(h.inventory,p);h.emit("p","Spawn",p)
  if not delay then h.emit("p","Ready",p)end
  return p,h.sessions.ResolveEnginePlayer(p,account)
 end
 h.p,h.s=h.spawn("engine-a",delayReady)
 function h.inspect()local c=h.identity.ResolveTrustedBinding(h.s.id);return {account_id="acct-a",character_id="10",character_version="1",ownership_version="1",lifecycle="ACTIVE",lease_state="HELD",session_id=h.s.id,holder_id=c and c.holderId or "old",generation="E1",fence="8",authorization_id=activation}end
 h.db={Select=function(_,sql,...)
  local p=table.pack(...);h.queries[#h.queries+1]={sql=sql,p=p}
  if h.errorOn and sql:find(h.errorOn,1,true)then return {},"PRIVATE_CONNECTION_LOSS"end
  if h.onQuery then h.onQuery(sql)end
  if sql:find("open_v1",1,true)then return {{runtime_id=runtime,runtime_proof=proof}}
  elseif sql:find("map_v1",1,true)then assert(p[1]=="engine-a");return {{status="MAPPED",account_id="acct-a"}}
  elseif sql:find("activate_v1",1,true)then assert(p[1]==runtime and p[2]==proof and p[3]=="engine-a");return {{status=h.activationStatus or"ACTIVE",account_id="acct-a",activation_id=activation,fence="8"}}
  elseif sql:find("valid_v1",1,true)then return {{status=h.valid and"VALID"or"INVALID"}}
  elseif sql:find("revoke_v1",1,true)then h.valid=false;return {{status="REVOKED"}}
  elseif sql:find("close_v1",1,true)then h.valid=false;return {{status="CLOSED"}}
  elseif sql:find("inspect_v1",1,true)then return h.missing and {}or{h.inspect()}end
  error("UNEXPECTED_SQL")
 end,SelectAsync=function(_,sql,done,...)
  local p=table.pack(...);h.async[#h.async+1]={sql=sql,p=p};assert(sql:find("imperium_writer.",1,true)and p[1]==runtime and p[2]==proof and p[3]=="engine-a")
  h.reply=done;if not h.defer then done({{status=sql:find("prepare_v2",1,true)and"DURABLE"or"COMMITTED"}})end
 end,Close=function()h.dbClosed=h.dbClosed+1 end}
 h.writer=Writer.new({resolveIdentity=h.identity.ResolveTrustedBinding,connect=function()return h.db end})
 function h.start()assert(h.writer.Start());assert(h.writer.MapAccount(h.s.id));return assert(h.writer.Activate(h.s.id,"10"))end
 function h.pipeline()
  local function connection()return assert(h.writer.CreatePersistenceConnection(h.s.id,"10"))end
  local journal=Journal.new({connect=connection,isCurrent=function()return h.state=="RUNNING"end,authorizeWrite=function()return true end,authorizeRead=function()return false end})
  local ownership=Ownership.new({resolveIdentity=h.identity.ResolveTrustedBinding,connect=function()return h.db end,validateActivation=h.writer.ValidateActivation,schedule=function()return 1 end,cancel=function()end})
  return Bridge.new(Adapter,{getRuntimeState=function()return h.state end,getGeneration=function()return h.generation end,getSession=h.sessions.View.Get,resolveAuthorization=ownership.ResolveAuthorization,
  connect=connection,prepare=journal.Prepare,validatePayload=function()return '{"schema":1,"value":110}'end,schedule=function(f)h.timeout=f;return 1 end,cancel=function()end})
 end
 return h
end
return function(t)
 local function test(n,f)t:test("account writer "..n,f)end
 test("start once, private proof never returned as account grant",function()local h=setup();local g=h.start();assert(g.accountId=="acct-a"and not g.runtime_proof and g.fence=="8");local ok,code=h.writer.Start();assert(not ok and code=="ALREADY_STARTED")end)
 test("native account maps to separate application identity",function()local h=setup();assert(h.writer.Start());local a=h.writer.MapAccount(h.s.id,{engineAccountId="spoof"});assert(a.accountId=="acct-a")end)
 test("fake client identity table cannot map",function()local h=setup();h.writer.Start();local n=#h.queries;assert(not h.writer.MapAccount({sessionId=h.s.id,engineAccountId="engine-a"})and #h.queries==n)end)
 test("mapping requires native ready Session",function()
  local h=setup(true);assert(h.writer.Start())
  h.emit("s","PlayerDisconnect",nil,"engine-a")
  local n=#h.queries;assert(not h.writer.MapAccount(h.s.id) and #h.queries==n)
  h.emit("p","Ready",h.p);assert(h.writer.MapAccount(h.s.id))
 end)
 test("missing dependencies do not connect",function()local s=Writer.new();assert(not s.Start()and not s.Activate("s","10"))end)
 test("document load decodes schema 2 payload and rejects invalid documents",function()
  local h=setup()
  local doc=module("CharacterDocument").new({json=module("Json"),modules={}})
  local base=h.db
  local proxy={Select=function(_,sql,...)
   if sql:find("load_character_v3",1,true)then return {{status="LOADED",character_version="3",character_value="7",document=h.stored}}end
   return base.Select(base,sql,...)
  end,SelectAsync=base.SelectAsync,Close=base.Close}
  h.writer=Writer.new({resolveIdentity=h.identity.ResolveTrustedBinding,connect=function()return proxy end,document=doc})
  assert(h.writer.Start()and h.writer.MapAccount(h.s.id))
  h.stored='{"core":{"name":"H"},"modules":{}}'
  local loaded=assert(h.writer.LoadCharacter(h.s.id,"10"))
  assert(loaded.version=="3"and loaded.payload.schema==2 and loaded.payload.value==7 and loaded.payload.document.core.name=="H")
  h.stored=nil
  loaded=assert(h.writer.LoadCharacter(h.s.id,"10"))
  assert(next(loaded.payload.document.core)==nil and next(loaded.payload.document.modules)==nil)
  h.stored='{"core":[]}'
  assert(h.writer.LoadCharacter(h.s.id,"10")==nil)
  h.stored='{bad'
  assert(h.writer.LoadCharacter(h.s.id,"10")==nil)
 end)
 test("document and lab moduleData together are not configured",function()
  local h=setup()
  local doc=module("CharacterDocument").new({json=module("Json"),modules={}})
  local w=Writer.new({resolveIdentity=h.identity.ResolveTrustedBinding,connect=function()return h.db end,document=doc,moduleData={}})
  local ok,code=w.Start();assert(not ok and code=="NOT_CONFIGURED")
 end)
 test("unstarted activation denied",function()local h=setup();local _,code=h.writer.Activate(h.s.id,"10");assert(code=="NOT_STARTED")end)
 for _,c in ipairs({"0","-1","",false,1,"9223372036854775808"})do test("invalid character "..tostring(c),function()local h=setup();h.writer.Start();assert(not h.writer.Activate(h.s.id,c)and not h.writer.CreatePersistenceConnection(h.s.id,c))end)end
 test("nil character fails closed",function()local h=setup();h.writer.Start();assert(not h.writer.Activate(h.s.id,nil))end)
 test("repeated activation reuses known scope",function()local h=setup();local first=h.start();local n=#h.queries;local again=h.writer.Activate(h.s.id,"10");assert(again.authorizationId==first.authorizationId and #h.queries==n+1)end)
 test("wrong account cannot overwrite cached authority",function()local h=setup();local g=h.start();g.accountId="other";assert(not h.writer.ValidateActivation(h.identity.ResolveTrustedBinding(h.s.id),g))end)
 for _,k in ipairs({"holderId","sessionId","generation","fence","authorizationId"})do test("wrong old grant "..k,function()local h=setup();local g=h.start();g[k]=k=="fence"and"7"or"other";assert(not h.writer.ValidateActivation(h.identity.ResolveTrustedBinding(h.s.id),g))end)end
 test("mapping DB error remains UNKNOWN",function()local h=setup();h.writer.Start();h.errorOn="map_v1";local _,code=h.writer.MapAccount(h.s.id);assert(code=="UNKNOWN")end)
 test("activation response loss not retried as new activation",function()local h=setup();h.writer.Start();h.errorOn="activate_v1";assert(not h.writer.Activate(h.s.id,"10"));h.errorOn=nil;local n=#h.queries;local _,code=h.writer.Activate(h.s.id,"10");assert(code=="UNKNOWN"and #h.queries==n);assert(h.writer.ResolveActivation(h.s.id,"10"))end)
 test("UNKNOWN cannot grant Bridge before explicit receipt resolution",function()local h=setup();h.writer.Start();h.errorOn="activate_v1";h.writer.Activate(h.s.id,"10");h.errorOn=nil;assert(not h.pipeline().Open(h.s.id,"10"));assert(h.writer.ResolveActivation(h.s.id,"10"));assert(h.pipeline().Open(h.s.id,"10"))end)
 test("missing activation receipt stays UNKNOWN",function()local h=setup();h.writer.Start();h.errorOn="activate_v1";h.writer.Activate(h.s.id,"10");h.errorOn=nil;h.missing=true;local _,code=h.writer.ResolveActivation(h.s.id,"10");assert(code=="UNKNOWN")end)
 test("open response loss cannot silently create another runtime",function()local h=setup();h.errorOn="open_v1";assert(not h.writer.Start());h.errorOn=nil;local n=#h.queries;assert(not h.writer.Start()and #h.queries==n)end)
 test("DB says stale or restarted runtime: proof denied",function()local h=setup();local g=h.start();h.valid=false;assert(not h.writer.ValidateActivation(h.identity.ResolveTrustedBinding(h.s.id),g))end)
 test("generation change invalidates activation",function()local h=setup();h.start();h.generation="E2";assert(not h.writer.CreatePersistenceConnection(h.s.id,"10"))end)
 test("reentrant generation change cannot publish activation",function()local h=setup();h.writer.Start();h.onQuery=function(sql)if sql:find("activate_v1",1,true)then h.generation="E2"end end;assert(not h.writer.Activate(h.s.id,"10"))end)
 test("Destroy invokes exact revocation hook",function()local h=setup();h.start();h.emit("p","Destroy",h.p);assert(not h.valid and not h.writer.CreatePersistenceConnection(h.s.id,"10"))end)
 test("ambiguous disconnect preserves the first writer proof",function()
  local h=setup();local grant=h.start();h.emit("s","PlayerDisconnect",nil,"engine-a")
  assert(h.sessions.View.Get(h.s.id) and h.writer.ValidateActivation(h.identity.ResolveTrustedBinding(h.s.id),grant))
 end)
 test("reconnect cannot reuse former holder",function()local h=setup();h.start();h.emit("p","Destroy",h.p);local _,s=h.spawn("engine-a");assert(s.id~=h.s.id and not h.writer.CreatePersistenceConnection(s.id,"10"))end)
 test("D5 conflict never maps or activates",function()local h=setup();h.start();h.spawn("engine-a");local n=#h.queries;assert(not h.writer.Activate("E1:2","10")and #h.queries==n)end)
 test("revoke error denies local authority immediately",function()local h=setup();h.start();h.errorOn="revoke_v1";local ok,code=h.writer.Revoke(h.s.id);assert(not ok and code=="UNKNOWN"and not h.writer.CreatePersistenceConnection(h.s.id,"10"))end)
 test("real Lua pipeline prepares before protected apply",function()local h=setup();h.start();local lease=assert(h.pipeline().Open(h.s.id,"10"));local result;lease.Submit({operationId="op",characterId="10",expectedVersion="1",payload={}},function(v)result=v end);assert(result.status=="COMMITTED"and #h.async==2 and h.async[1].sql:find("prepare_v2",1,true)and h.async[2].sql:find("apply_v2",1,true))end)
 test("late SQL callback cannot notify new generation",function()local h=setup();h.start();h.defer=true;local lease=assert(h.pipeline().Open(h.s.id,"10"));lease.Submit({operationId="op",characterId="10",expectedVersion="1",payload={}},function()h.notify=h.notify+1 end);h.generation="E2";h.reply({{status="DURABLE"}});assert(h.notify==0 and lease.GetOperation("op").status=="UNKNOWN")end)
 test("proxy does not forward arbitrary SQL",function()local h=setup();h.start();local proxy=h.writer.CreatePersistenceConnection(h.s.id,"10");local status;proxy:SelectAsync("DELETE FROM private.character",function(r)status=r[1].status end);assert(status=="REJECTED"and #h.async==0)end)
 test("close invalidates identity callbacks and closes owned connection",function()local h=setup();h.start();assert(h.writer.Close());assert(h.dbClosed==1 and not h.writer.Close()and not h.writer.Activate(h.s.id,"10"))end)
 test("identity unload revokes known grants",function()local h=setup();h.start();h.identity.Close();assert(not h.valid and not h.writer.CreatePersistenceConnection(h.s.id,"10"))end)
 test("runtime FAILED cannot authorize",function()local h=setup();h.start();h.state="FAILED";assert(not h.writer.CreatePersistenceConnection(h.s.id,"10"))end)
 -- Runtime liveness (0018): open_v2 only on the dedicated handle, released after close_v1.
 local function liveSetup(reply)
  local h=setup();local live={queries={},closed=0}
  live.Select=function(_,sql)live.queries[#live.queries+1]=sql;if reply then return reply(sql)end;return {{runtime_id=runtime,runtime_proof=proof,liveness_key="7"}}end
  live.Close=function()live.closed=live.closed+1;live.mainClosedFirst=h.dbClosed==1 end
  h.live=live
  h.writer=Writer.new({resolveIdentity=h.identity.ResolveTrustedBinding,connect=function()return h.db end,connectLiveness=function()return live end})
  return h
 end
 local function mainSaw(h,name)for _,q in ipairs(h.queries)do if q.sql:find(name,1,true)then return true end end;return false end
 test("liveness runtime opens only on dedicated handle",function()local h=liveSetup();h.start();assert(#h.live.queries==1 and h.live.queries[1]:find("open_v2",1,true));assert(not mainSaw(h,"open_v1")and not mainSaw(h,"open_v2"))end)
 test("liveness lock released only after close_v1",function()local h=liveSetup();h.start();assert(h.writer.Close());assert(mainSaw(h,"close_v1")and h.live.closed==1 and h.live.mainClosedFirst and #h.live.queries==1)end)
 test("liveness open loss closes handle and is not retried",function()local h=liveSetup(function()return {},"PRIVATE_CONNECTION_LOSS"end);local ok,code=h.writer.Start();assert(not ok and code=="UNKNOWN"and h.live.closed==1);assert(not h.writer.Start()and #h.live.queries==1)end)
 test("liveness row without key fails closed",function()local h=liveSetup(function()return {{runtime_id=runtime,runtime_proof=proof}}end);assert(not h.writer.Start()and h.live.closed==1 and not h.writer.Activate(h.s.id,"10"))end)
 test("invalid liveness dependency is not configured",function()local h=setup();local w=Writer.new({resolveIdentity=h.identity.ResolveTrustedBinding,connect=function()return h.db end,connectLiveness=true});local ok,code=w.Start();assert(not ok and code=="NOT_CONFIGURED"and #h.queries==0)end)
end
