-- SPDX-License-Identifier: MPL-2.0
local dir=arg[0]:match("^(.*[/\\])")or"./";local root=dir.."../src/imperium-core/Server/"
local Adapter=assert(loadfile(root.."PersistenceAdapter.lua"))();local Journal=assert(loadfile(root.."PersistenceJournal.lua"))()
local function setup()
 local h={calls=0,current=true,notifications=0,ledger={},order={}}
 local deps={connect=function()return {SelectAsync=function(_,sql,done,...)h.calls=h.calls+1;h.order[#h.order+1]="apply";h.reply=done end,Close=function()end}end,
 authorize=function()return {accountId="acct-a",holderId="s1",fence="7",generation="gen-1",authorizationId="grant-1"}end,isCurrent=function()return h.current end,
 validatePayload=function()return '{"schema":1,"value":110}'end,schedule=function(fn)h.timeout=fn;return 1 end,cancel=function()end,
 prepare=function(e,done)h.order[#h.order+1]="prepare";h.envelope=e;h.prepared=done end}
 h.request=function()return {operationId="op",characterId="1",expectedVersion="1",payload={}}end
 h.done=function(r)h.notifications=h.notifications+1;h.result=r end
 return h,deps
end
local function envelope()return {operationId="op",characterId="1",accountId="acct-a",holderId="s1",fence="7",expectedVersion="1",payload='{"schema":1,"value":110}',generation="gen-1",authorizationId="grant-1"}end
local function journalSetup()
 local h={current=true,write=true,read=true,calls=0,closes=0}
 local deps={isCurrent=function()return h.current end,authorizeWrite=function()return h.write end,authorizeRead=function()return h.read end,
 connect=function()return {SelectAsync=function(_,sql,done,...)h.calls=h.calls+1;h.sql=sql;h.params=table.pack(...);h.reply=done end,
 Select=function()return h.rows or {} end,Close=function()h.closes=h.closes+1 end}end}
 return h,deps
end
return function(t)
 local function test(n,fn)t:test("durable "..n,fn)end
 test("crash before pending leaves no dispatch",function()local h,d=setup();local a=Adapter.new(d);a.Close();assert(a.Submit(h.request(),h.done).code=="ADAPTER_CLOSED" and #h.order==0 and h.calls==0)end)
 test("durable prepare reply lost cannot trigger apply",function()local h,d=setup();local disk={};d.prepare=function(e,done)disk[e.operationId]=e;h.prepared=done end;local a=Adapter.new(d);a.Submit(h.request(),h.done);h.timeout();assert(disk.op and a.GetOperation("op").status=="UNKNOWN"and h.calls==0);h.prepared("DURABLE");assert(h.calls==0)end)
 test("missing prepare disables adapter",function()local h,d=setup();d.prepare=nil;assert(Adapter.new(d).Submit(h.request(),h.done).code=="NOT_CONFIGURED"and h.calls==0)end)
 test("no apply before durable acknowledgement",function()local h,d=setup();local a=Adapter.new(d);a.Submit(h.request(),h.done);assert(h.calls==0 and h.envelope.authorizationId=="grant-1" and h.envelope.generation=="gen-1");h.prepared("DURABLE");assert(h.calls==1 and h.order[1]=="prepare" and h.order[2]=="apply")end)
 test("prepare unknown never applies",function()local h,d=setup();local a=Adapter.new(d);a.Submit(h.request(),h.done);h.prepared("UNKNOWN");assert(h.result.status=="UNKNOWN"and not h.result.dispatched and h.calls==0);a.Submit(h.request(),h.done);assert(h.calls==0)end)
 test("prepare conflict never applies",function()local h,d=setup();Adapter.new(d).Submit(h.request(),h.done);h.prepared("CONFLICT");assert(h.result.status=="CONFLICT"and h.calls==0)end)
 test("resolved tombstone cannot reopen write",function()local h,d=setup();Adapter.new(d).Submit(h.request(),h.done);h.prepared("RESOLVED");assert(h.result.status=="UNKNOWN"and h.calls==0)end)
 test("prepare throw stays UNKNOWN",function()local h,d=setup();d.prepare=function()error("network")end;local x=Adapter.new(d).Submit(h.request(),h.done);assert(x.status=="UNKNOWN"and h.calls==0)end)
 test("prepare timeout cannot late dispatch",function()local h,d=setup();local a=Adapter.new(d);a.Submit(h.request(),h.done);h.timeout();h.prepared("DURABLE");assert(h.calls==0 and a.GetOperation("op").code=="TIMEOUT")end)
 test("unload after pending before apply",function()local h,d=setup();local a=Adapter.new(d);a.Submit(h.request(),h.done);a.Close();h.prepared("DURABLE");assert(h.calls==0 and h.notifications==0 and a.GetOperation("op").status=="UNKNOWN")end)
 test("revocation between prepare and apply",function()local h,d=setup();Adapter.new(d).Submit(h.request(),h.done);h.current=false;h.prepared("DURABLE");assert(h.calls==0 and h.notifications==0)end)
 test("duplicate prepare callback applies once",function()local h,d=setup();Adapter.new(d).Submit(h.request(),h.done);h.prepared("DURABLE");h.prepared("DURABLE");assert(h.calls==1)end)
 test("lost apply response retains durable unknown",function()local h,d=setup();local a=Adapter.new(d);a.Submit(h.request(),h.done);h.prepared("DURABLE");h.timeout();h.reply({{status="COMMITTED"}});assert(a.GetOperation("op").status=="UNKNOWN" and h.calls==1 and h.notifications==1)end)
 test("journal default fail closed",function()local result;local j=Journal.new();j.Prepare(envelope(),function(x)result=x end);assert(result=="UNKNOWN"and not j.LoadPending())end)
 test("journal requires explicit durable DB response",function()local h,d=journalSetup();local status;Journal.new(d).Prepare(envelope(),function(s)status=s end);assert(status==nil and h.calls==1);h.reply({{status="DURABLE"}});assert(status=="DURABLE"and h.params.n==9 and h.params[9]=="grant-1")end)
 test("journal error cannot promise durable",function()local h,d=journalSetup();local status;Journal.new(d).Prepare(envelope(),function(s)status=s end);h.reply({},"secret");assert(status=="UNKNOWN"and h.closes==1)end)
 test("journal malformed response unknown",function()local h,d=journalSetup();local status;Journal.new(d).Prepare(envelope(),function(s)status=s end);h.reply({{status="OK"}});assert(status=="UNKNOWN")end)
 test("journal revoked prepare suppresses callback",function()local h,d=journalSetup();local count=0;Journal.new(d).Prepare(envelope(),function()count=count+1 end);h.current=false;h.reply({{status="DURABLE"}});assert(count==0)end)
 test("ack requires known pending",function()local h,d=journalSetup();local status;local j=Journal.new(d);assert(not j.Acknowledge("op","2",function(s)status=s end));assert(status=="UNKNOWN"and h.calls==0)end)
 test("cleanup separate from prepare and receipt",function()local h,d=journalSetup();local j=Journal.new(d);j.Prepare(envelope(),function()end);h.reply({{status="DURABLE"}});assert(h.calls==1);local status;j.Acknowledge("op","2",function(s)status=s end);assert(h.sql:find("acknowledge_v1",1,true)and h.params[10]=="2");h.reply({{status="RESOLVED"}});assert(status=="RESOLVED")end)
 test("cleanup failure retains pending expectation",function()local h,d=journalSetup();local j=Journal.new(d);j.Prepare(envelope(),function()end);h.reply({{status="DURABLE"}});local status;j.Acknowledge("op","2",function(s)status=s end);h.reply({},"connection");assert(status=="UNKNOWN");assert(j.Acknowledge("op","2",function()end))end)
 test("verified ACK forgets the envelope and late duplicate prepare cannot restore it",function()
  local h,d=journalSetup()
  local j=Journal.new(d)
  j.Prepare(envelope(),function()end)
  local firstPrepare=h.reply
  j.Prepare(envelope(),function()end)
  local delayedPrepare=h.reply
  firstPrepare({{status="DURABLE"}})
  local callbacks,status=0
  assert(j.Acknowledge("op","2",function(result)callbacks=callbacks+1;status=result end))
  local ack=h.reply
  ack({{status="RESOLVED"}})
  ack({{status="RESOLVED"}})
  delayedPrepare({{status="DURABLE"}})
  assert(callbacks==1 and status=="RESOLVED")
  local ok,reason=j.Acknowledge("op","2",function(result)status=result end)
  assert(not ok and reason=="UNVERIFIED_OPERATION" and status=="UNKNOWN" and h.calls==3)
  j.Prepare(envelope(),function(result)status=result end)
  h.reply({{status="RESOLVED"}})
  assert(status=="RESOLVED" and not j.Acknowledge("op","2",function()end) and h.calls==4)
 end)
 test("closing the journal drops local ACK state and ignores late errors",function()
  local h,d=journalSetup()
  local j=Journal.new(d)
  j.Prepare(envelope(),function()end)
  h.reply({{status="DURABLE"}})
  local delivered=0
  assert(j.Acknowledge("op","2",function()delivered=delivered+1 end))
  assert(j.Close())
  h.reply({},"late-error")
  assert(not j.Acknowledge("op","2",function()end))
  assert(delivered==0 and h.closes==1 and h.calls==2)
 end)
 test("journal Close suppresses old callback",function()local h,d=journalSetup();local count=0;local j=Journal.new(d);j.Prepare(envelope(),function()count=count+1 end);j.Close();h.reply({{status="DURABLE"}});assert(count==0 and h.closes==1 and not j.Close())end)
 test("restart load supplies recovery envelope",function()local h,d=journalSetup();local e=envelope();h.rows={{operation_id=e.operationId,character_id=e.characterId,account_id=e.accountId,holder_id=e.holderId,fence=e.fence,expected_version=e.expectedVersion,payload=e.payload,generation=e.generation,authorization_id=e.authorizationId}};local j=Journal.new(d);local list=assert(j.LoadPending());assert(list[1].authorizationId=="grant-1");assert(j.Acknowledge("op","2",function()end))end)
 test("malformed journal reload rejected",function()local h,d=journalSetup();h.rows={{operation_id="op"}};assert(not Journal.new(d).LoadPending()and h.calls==0)end)
 test("unauthorized journal cannot send query",function()local h,d=journalSetup();h.write=false;local status;Journal.new(d).Prepare(envelope(),function(s)status=s end);assert(status=="UNKNOWN"and h.calls==0)end)
end
