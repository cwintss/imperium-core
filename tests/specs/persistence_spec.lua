-- SPDX-License-Identifier: MPL-2.0
local dir=arg[0]:match("^(.*[/\\])") or "./"
local A=assert(loadfile(dir.."../src/imperium-core/Server/PersistenceAdapter.lua"))()
local function request()return {operationId="op-1",characterId="1",expectedVersion="1",payload={value=110}}end
local function setup()
 local h={calls=0,closed=0,notifications=0,current=true,timers={}}
 local db={SelectAsync=function(_,sql,cb,...)h.calls=h.calls+1;h.sql=sql;h.params=table.pack(...);h.reply=cb end,Close=function()h.closed=h.closed+1 end}
 local d={prepare=function(_,done)done("DURABLE")end,connect=function()return db end,authorize=function()return {accountId="acct-a",holderId="s1",fence="7",generation="g1"}end,
 isCurrent=function()return h.current end,validatePayload=function(p)if type(p)=="table" and p.value==110 then return '{"schema":1,"value":110}'end end,
 schedule=function(fn)h.timeout=fn;return 1 end,cancel=function()h.cancelled=true end}
 h.done=function(x)h.notifications=h.notifications+1;h.result=x end
 return h,d
end
return function(t)
 local function test(name,fn)t:test("persistence "..name,fn)end
 test("default construction fails closed",function()local a=A.new();assert(a.Submit(request(),function()end).code=="NOT_CONFIGURED")end)
 test("valid single dispatch uses parameters",function()local h,d=setup();local a=A.new(d);local x=a.Submit(request(),h.done);assert(x.status=="UNKNOWN" and x.dispatched and h.calls==1 and h.params.n==7);assert(h.params[3]=="acct-a" and h.params[5]=="7" and not h.sql:find("acct%-a"));h.reply({{status="COMMITTED"}});assert(h.result.status=="COMMITTED" and h.notifications==1)end)
 for _,key in ipairs({"operationId","characterId","expectedVersion"})do test("missing "..key,function()local h,d=setup();local q=request();q[key]=nil;assert(A.new(d).Submit(q,h.done).code=="INVALID_REQUEST" and h.calls==0)end)end
 for _,token in ipairs({"0","-1","01","9223372036854775808",7})do test("invalid fence "..tostring(token),function()local h,d=setup();d.authorize=function()return {accountId="acct-a",holderId="s1",fence=token,generation="g"}end;assert(A.new(d).Submit(request(),h.done).code=="AUTHORIZATION_REQUIRED" and h.calls==0)end)end
 test("max bigint retained exactly",function()local h,d=setup();d.authorize=function()return {accountId="acct-a",holderId="s1",fence="9223372036854775807",generation="g"}end;A.new(d).Submit(request(),h.done);assert(h.params[5]=="9223372036854775807")end)
 for _,key in ipairs({"accountId","holderId","fence","generation"})do test("missing authorized "..key,function()local h,d=setup();local original=d.authorize;d.authorize=function(...)local c=original(...);c[key]=nil;return c end;assert(A.new(d).Submit(request(),h.done).code=="AUTHORIZATION_REQUIRED" and h.calls==0)end)end
 test("synchronous callback is settled once",function()local h,d=setup();d.connect=function()return {SelectAsync=function(_,sql,done)done({{status="COMMITTED"}})end}end;assert(A.new(d).Submit(request(),h.done).status=="COMMITTED" and h.notifications==1 and h.cancelled)end)
 test("consumer exception cannot change DB outcome",function()local h,d=setup();local a=A.new(d);a.Submit(request(),function()error("consumer")end);h.reply({{status="COMMITTED"}});assert(a.GetOperation("op-1").status=="COMMITTED")end)
 test("no authorization",function()local h,d=setup();d.authorize=function()return nil end;assert(A.new(d).Submit(request(),h.done).code=="AUTHORIZATION_REQUIRED" and h.calls==0)end)
 test("spoofed account request rejected",function()local h,d=setup();local q=request();q.accountId="victim";assert(A.new(d).Submit(q,h.done).code=="INVALID_REQUEST" and h.calls==0)end)
 test("invalid payload",function()local h,d=setup();local q=request();q.payload={};assert(A.new(d).Submit(q,h.done).code=="INVALID_PAYLOAD" and h.calls==0)end)
 test("authorization exception is safe",function()local h,d=setup();d.authorize=function()error("secret")end;assert(A.new(d).Submit(request(),h.done).code=="AUTHORIZATION_REQUIRED")end)
 test("validation exception is safe",function()local h,d=setup();d.validatePayload=function()error("secret")end;assert(A.new(d).Submit(request(),h.done).code=="INVALID_PAYLOAD")end)
 test("connection failure before dispatch",function()local h,d=setup();d.connect=function()error("password")end;local x=A.new(d).Submit(request(),h.done);assert(x.code=="DB_UNAVAILABLE" and not x.dispatched and h.calls==0)end)
 test("database error means UNKNOWN",function()local h,d=setup();local a=A.new(d);a.Submit(request(),h.done);h.reply({},"secret");assert(h.result.status=="UNKNOWN" and h.result.code=="DATABASE_ERROR")end)
 test("dispatch exception means UNKNOWN",function()local h,d=setup();d.connect=function()return {SelectAsync=function()error("secret")end}end;local x=A.new(d).Submit(request(),h.done);assert(x.status=="UNKNOWN" and x.dispatched and x.code=="DISPATCH_ERROR")end)
 test("timeout remains UNKNOWN despite late success",function()local h,d=setup();local a=A.new(d);a.Submit(request(),h.done);h.timeout();h.reply({{status="COMMITTED"}});assert(h.notifications==1 and a.GetOperation("op-1").code=="TIMEOUT")end)
 test("duplicate callback has one effect",function()local h,d=setup();A.new(d).Submit(request(),h.done);h.reply({{status="COMMITTED"}});h.reply({{status="REJECTED"}});assert(h.notifications==1 and h.result.status=="COMMITTED")end)
 test("old context suppresses callback",function()local h,d=setup();local a=A.new(d);a.Submit(request(),h.done);h.current=false;h.reply({{status="COMMITTED"}});assert(h.notifications==0 and a.GetOperation("op-1").status=="UNKNOWN")end)
 test("FAILED runtime rejects before SQL",function()local h,d=setup();h.current=false;assert(A.new(d).Submit(request(),h.done).code=="STALE_CONTEXT" and h.calls==0)end)
 test("unload closes once and ignores old callback",function()local h,d=setup();local a=A.new(d);a.Submit(request(),h.done);assert(a.Close());assert(not a.Close());h.reply({{status="COMMITTED"}});assert(h.closed==1 and h.notifications==0 and a.GetOperation("op-1").code=="ADAPTER_CLOSED");assert(a.Submit(request(),h.done).code=="ADAPTER_CLOSED")end)
 test("reload never revives old instance",function()local h,d=setup();local a=A.new(d);a.Submit(request(),h.done);local old=h.reply;a.Close();local b=A.new(d);b.Submit(request(),h.done);old({{status="COMMITTED"}});assert(b.GetOperation("op-1").code=="PENDING" and h.notifications==0)end)
 test("same ID does not dispatch twice",function()local h,d=setup();local a=A.new(d);a.Submit(request(),h.done);a.Submit(request(),h.done);assert(h.calls==1);h.timeout();a.Submit(request(),h.done);assert(h.calls==1)end)
 test("same ID different intent conflicts",function()local h,d=setup();local a=A.new(d);a.Submit(request(),h.done);local q=request();q.expectedVersion="2";assert(a.Submit(q,h.done).code=="OPERATION_CONFLICT" and h.calls==1)end)
 for _,status in ipairs({"REPLAY","REJECTED","CONFLICT","INVALID","INCOMPLETE","MYSTERY"})do test("response "..status,function()local h,d=setup();A.new(d).Submit(request(),h.done);h.reply({{status=status}});local expect=({INVALID="REJECTED",INCOMPLETE="REJECTED",MYSTERY="UNKNOWN"})[status] or status;assert(h.result.status==expect)end)end
 test("malformed response UNKNOWN",function()local h,d=setup();A.new(d).Submit(request(),h.done);h.reply({});assert(h.result.status=="UNKNOWN")end)
 test("snapshot detached",function()local h,d=setup();local a=A.new(d);a.Submit(request(),h.done);local x=a.GetOperation("op-1");x.status="COMMITTED";assert(a.GetOperation("op-1").status=="UNKNOWN")end)
 test("missing receipt is not terminal",function()local h,d=setup();local x,code=A.new(d).GetOperation("missing");assert(x==nil and code=="NOT_FOUND_NOT_TERMINAL")end)
 test("timer failure avoids SQL",function()local h,d=setup();d.schedule=function()error("fail")end;assert(A.new(d).Submit(request(),h.done).code=="TIMER_UNAVAILABLE" and h.calls==0)end)
 test("generation change cannot reuse cached outcome",function()local h,d=setup();local gen="g1";d.authorize=function()return {accountId="acct-a",holderId="s1",fence="7",generation=gen}end;local a=A.new(d);a.Submit(request(),h.done);h.reply({{status="COMMITTED"}});gen="g2";assert(a.Submit(request(),h.done).code=="STALE_OPERATION" and h.calls==1)end)
 test("reentrant close during connect releases handle",function()local h,d=setup();local original=d.connect;local a;d.connect=function()a.Close();return original()end;a=A.new(d);assert(a.Submit(request(),h.done).code=="ADAPTER_CLOSED" and h.closed==1 and h.calls==0)end)
 test("bounded registry preserves UNKNOWN",function()local h,d=setup();local a=A.new(d);for i=1,256 do local q=request();q.operationId="op-"..i;a.Submit(q,h.done)end;local q=request();q.operationId="overflow";assert(a.Submit(q,h.done).code=="CAPACITY_REACHED" and h.calls==256);assert(a.GetOperation("op-1").status=="UNKNOWN");a.Close()end)
 test("terminal reply frees exactly one slot before notifying",function()
  local h,d=setup()
  local a=A.new(d)
  local function submit(id,done)
   local q=request();q.operationId=id
   return a.Submit(q,done or h.done)
  end
  local replacement,notifications
  notifications=0
  submit("terminal",function(result)
   notifications=notifications+1
   if result.status=="COMMITTED"then replacement=submit("replacement")end
  end)
  local terminalReply=h.reply
  submit("timed-out")
  local lateReply=h.reply
  h.timeout()
  lateReply({{status="COMMITTED"}})
  for i=1,254 do submit("pending-"..i)end
  assert(submit("overflow").code=="CAPACITY_REACHED")
  terminalReply({{status="COMMITTED"}})
  terminalReply({{status="REPLAY"}})
  assert(notifications==1 and replacement and replacement.dispatched)
  assert(submit("overflow").code=="CAPACITY_REACHED" and h.calls==257)
  assert(a.GetOperation("timed-out").code=="TIMEOUT" and a.GetOperation("terminal").status=="COMMITTED")
  assert(a.Close() and a.GetOperation("replacement").code=="ADAPTER_CLOSED")
 end)
 test("reentrant connection cannot reserve the same UUID twice",function()
  local h,d=setup()
  local connect=d.connect
  local nested,a
  local first=true
  d.connect=function()
   if first then first=false;nested=a.Submit(request(),h.done)end
   local handle=connect()
   return {SelectAsync=handle.SelectAsync,Close=handle.Close}
  end
  a=A.new(d)
  local outer=a.Submit(request(),h.done)
  assert(nested.dispatched and outer.dispatched and h.calls==1 and h.closed==1)
  h.reply({{status="COMMITTED"}})
  assert(h.notifications==1 and a.Close() and h.closed==2)
 end)
 test("one character lease completes 384 saves without retaining journal envelopes",function()
  local function module(name)return dofile(dir.."../src/imperium-core/Server/"..name..".lua")end
  local Lifecycle,Operations,Bridge,Journal=module("CharacterLifecycle"),
   module("CharacterOperations"),module("PersistenceAuthorization"),module("PersistenceJournal")
  local binding={engineAccountId="fixture-native",sessionId="fixture-session",characterId="1",
   accountId="fixture-account",holderId="fixture-holder",fence="1",generation="fixture-gen",
   authorizationId="fixture-grant",authenticated=true}
  local state={version=1,prepared=0,applied=0,closed=0,timers=0,notified=0}
  local writer={
   MapAccount=function()return true end,
   LoadCharacter=function()return {version="1",payload={schema=1,value=0}}end,
   NextSelectionEpoch=function()return 1 end,
   ActivateSelection=function()return true end,
   ReleaseSelection=function()return true,"RELEASED"end,
   CreatePersistenceConnection=function()
    return {SelectAsync=function(_,sql,done,operation,_,_,_,_,expected)
     assert(tonumber(expected)==state.version)
     if sql:find("prepare_v1",1,true)then
      state.prepared=state.prepared+1;state.operation=operation
      done({{status="DURABLE"}})
     else
      assert(sql:find("apply_v1",1,true) and state.operation==operation)
      state.applied=state.applied+1;state.version=state.version+1
      done({{status="COMMITTED"}})
     end
    end,Close=function()state.closed=state.closed+1 end}
   end,
  }
  local weak=setmetatable({},{__mode="v"})
  local journalProbe={new=function(deps)
   local journal=Journal.new(deps)
   -- Inspect only the cache, retaining neither it nor the write lease.
   for i=1,20 do
    local name,value=debug.getupvalue(journal.Acknowledge,i)
    if name=="known"then weak.journalCache=value;break end
   end
   assert(weak.journalCache)
   return journal
  end}
  local lifecycle=Lifecycle.new(writer,function()return binding end,function(session,character,current)
   local lease=assert(Operations.OpenSave(Bridge,A,journalProbe,writer,
    {ResolveAuthorization=function()return binding end},{isCurrent=current,
     getRuntimeState=function()return "RUNNING"end,getGeneration=function()return binding.generation end,
     getSession=function()return {id=session,state="IDENTIFIED",conflict=false,client_ready=true}end,
     schedule=function()state.timers=state.timers+1;return state.timers end,
     cancel=function()state.timers=state.timers-1 end},session,character))
   weak.lease=lease
   return lease
  end)
  local session=binding.sessionId
  assert(lifecycle.Select(session,"1").status=="SELECTED")
  assert(lifecycle.Activate(session).status=="ACTIVE")
  local function save(i,value)
   return lifecycle.Save(session,{operationId="save-"..i,characterId="1",expectedVersion=tostring(i),
    payload={schema=1,value=value}},function(result)
     assert(result.status=="COMMITTED")
     state.notified=state.notified+1
    end)
  end
  for i=1,384 do assert(save(i,i).status=="COMMITTED")end
  assert(save(1,1).status=="COMMITTED" and save(1,99).code=="OPERATION_CONFLICT")
  assert(state.prepared==384 and state.applied==384 and state.notified==384 and state.timers==0)
  assert(next(weak.journalCache)==nil)
  assert(lifecycle.Unload(session) and state.closed==2)
  collectgarbage("collect")
  assert(weak.lease==nil and weak.journalCache==nil)
 end)
 test("document lease encodes schema 2 payloads and rejects invalid documents before SQL",function()
  local function module(name)return dofile(dir.."../src/imperium-core/Server/"..name..".lua")end
  local Lifecycle,Operations,Bridge,Journal=module("CharacterLifecycle"),
   module("CharacterOperations"),module("PersistenceAuthorization"),module("PersistenceJournal")
  local document=module("CharacterDocument").new({json=module("Json"),modules={sample={version=1,
   validate=function(data)if math.type(data.pool)~="integer"then return nil,"SAMPLE_INVALID"end;return data end}}})
  local binding={engineAccountId="fixture-native",sessionId="doc-session",characterId="1",
   accountId="fixture-account",holderId="fixture-holder",fence="1",generation="fixture-gen",
   authorizationId="fixture-grant",authenticated=true}
  local state={version=1,payloads={}}
  local writer={
   MapAccount=function()return true end,
   LoadCharacter=function()return {version="1",payload={schema=2,value=0,document=document.Empty()}}end,
   NextSelectionEpoch=function()return 1 end,
   ActivateSelection=function()return true end,
   ReleaseSelection=function()return true,"RELEASED"end,
   CreatePersistenceConnection=function()
    return {SelectAsync=function(_,sql,done,operation,_,_,_,_,expected,payload)
     if sql:find("prepare_v1",1,true)then state.payloads[#state.payloads+1]=payload;done({{status="DURABLE"}})
     else state.version=state.version+1;done({{status="COMMITTED"}})end
    end,Close=function()end}
   end,
  }
  local lifecycle=Lifecycle.new(writer,function()return binding end,function(session,character,current)
   return assert(Operations.OpenSave(Bridge,A,Journal,writer,
    {ResolveAuthorization=function()return binding end},{isCurrent=current,document=document,
     getRuntimeState=function()return "RUNNING"end,getGeneration=function()return binding.generation end,
     getSession=function()return {id=session,state="IDENTIFIED",conflict=false,client_ready=true}end,
     schedule=function()return 1 end,cancel=function()end},session,character))
  end)
  local session=binding.sessionId
  assert(lifecycle.Select(session,"1").status=="SELECTED" and lifecycle.Activate(session).status=="ACTIVE")
  local function save(i,payload)
   return lifecycle.Save(session,{operationId="doc-"..i,characterId="1",expectedVersion=tostring(i),payload=payload},function()end)
  end
  local doc={core={name="H"},modules={sample={version=1,data={pool=5}}}}
  assert(save(1,{schema=2,value=3,document=doc}).status=="COMMITTED")
  assert(state.payloads[1]=='{"document":{"core":{"name":"H"},"modules":{"sample":{"data":{"pool":5},"version":1}}},"schema":2,"value":3}',state.payloads[1])
  local before=#state.payloads
  local bad={{schema=1,value=3},{schema=2,value=3},{schema=2,value=3,document={core={},modules={sample={version=1,data={pool="x"}}}}},
   {schema=2,value=-1,document=doc},{schema=2,value=3,document=doc,extra=true}}
  for index,payload in ipairs(bad)do assert(save(10+index,payload).status=="REJECTED",index)end
  assert(#state.payloads==before,"invalid payloads never reach SQL")
  assert(lifecycle.Unload(session))
 end)
end
