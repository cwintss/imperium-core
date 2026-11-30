-- SPDX-License-Identifier: MPL-2.0
local dir=arg[0]:match("^(.*[/\\])")or"./"
local Recovery=assert(loadfile(dir.."../src/imperium-core/Server/PersistenceRecovery.lua"))()
local function setup()
 local h={allowed=true,current=true,calls=0,closed=0,notified=0}
 h.intent={operationId="lost",characterId="1",accountId="acct-a",holderId="s1",fence="7",expectedVersion="1",payload='{"schema":1,"value":110}'}
 h.receipt={outcome="MATCH",operation_id="lost",character_id="1",account_id="acct-a",holder_id="s1",fence="7",expected_version="1",payload_matches="MATCHED",integrity_verified="VERIFIED",result_version="2"}
 local deps={loadPending=function()return {h.intent}end,authorizeRead=function()return h.allowed end,isCurrent=function()return h.current end,
 connect=function()return {SelectAsync=function(_,sql,cb,...)h.calls=h.calls+1;h.sql=sql;h.params=table.pack(...);h.reply=cb end,Close=function()h.closed=h.closed+1 end}end,
 schedule=function(fn)h.timeout=fn;return 1 end,cancel=function()end}
 h.done=function(x)h.notified=h.notified+1;h.result=x end
 return h,deps
end
return function(t)
 local function test(name,fn)t:test("recovery "..name,fn)end
 test("default disabled",function()assert(not Recovery.new().LoadPending())end)
 test("reload pending preserves immutable expectation",function()local h,d=setup();local a=Recovery.new(d);assert(a.LoadPending());h.intent.accountId="modified";a.Resolve("lost",h.done);assert(h.params[3]=="acct-a" and h.sql:find("receipt_v1",1,true) and not h.sql:find("apply",1,true))end)
 test("verified receipt resolves without apply",function()local h,d=setup();local a=Recovery.new(d);a.LoadPending();a.Resolve("lost",h.done);h.reply({h.receipt});assert(h.result.status=="COMMITTED"and h.result.resultVersion=="2");a.Resolve("lost",h.done);assert(h.calls==1)end)
 test("absent remains UNKNOWN",function()local h,d=setup();local a=Recovery.new(d);a.LoadPending();a.Resolve("lost",h.done);h.reply({{outcome="ABSENT"}});assert(h.result.status=="UNKNOWN"and h.result.code=="RECEIPT_ABSENT")end)
 test("query error distinct from absent and reconnect",function()local h,d=setup();local a=Recovery.new(d);a.LoadPending();a.Resolve("lost",h.done);h.reply({},"secret");assert(h.result.code=="QUERY_ERROR"and h.closed==1);a.Resolve("lost",h.done);h.reply({h.receipt});assert(h.result.status=="COMMITTED"and h.calls==2)end)
 for _,key in ipairs({"operation_id","character_id","account_id","holder_id","fence","expected_version","payload_matches","integrity_verified","result_version"})do test("mismatch "..key,function()local h,d=setup();local a=Recovery.new(d);a.LoadPending();a.Resolve("lost",h.done);h.receipt[key]="bad";h.reply({h.receipt});assert(h.result.status=="UNKNOWN"and h.result.code=="RECEIPT_MISMATCH")end)end
 test("unauthorized cannot query",function()local h,d=setup();local a=Recovery.new(d);a.LoadPending();h.allowed=false;local x,code=a.Resolve("lost",h.done);assert(not x and code=="RECOVERY_UNAUTHORIZED" and h.calls==0 and a.GetOperation("lost").status=="UNKNOWN")end)
 test("late callback after revocation suppressed",function()local h,d=setup();local a=Recovery.new(d);a.LoadPending();a.Resolve("lost",h.done);h.allowed=false;h.reply({h.receipt});assert(h.notified==0 and a.GetOperation("lost").status=="UNKNOWN")end)
 test("old generation callback suppressed",function()local h,d=setup();local a=Recovery.new(d);a.LoadPending();a.Resolve("lost",h.done);h.current=false;h.reply({h.receipt});assert(h.notified==0 and a.GetOperation("lost").status=="UNKNOWN")end)
 test("Close and reload cannot revive callback",function()local h,d=setup();local a=Recovery.new(d);a.LoadPending();a.Resolve("lost",h.done);local old=h.reply;a.Close();local b=Recovery.new(d);b.LoadPending();old({h.receipt});assert(b.GetOperation("lost").status=="UNKNOWN"and h.notified==0 and h.closed==1);assert(not a.Close())end)
 test("timeout ignores later success",function()local h,d=setup();local a=Recovery.new(d);a.LoadPending();a.Resolve("lost",h.done);h.timeout();h.reply({h.receipt});assert(h.notified==1 and a.GetOperation("lost").code=="QUERY_TIMEOUT")end)
 test("duplicate callback ignored",function()local h,d=setup();local a=Recovery.new(d);a.LoadPending();a.Resolve("lost",h.done);h.reply({h.receipt});h.reply({},"failure");assert(h.notified==1 and a.GetOperation("lost").status=="COMMITTED")end)
 test("pending read error does not forget",function()local h,d=setup();local fail=false;d.loadPending=function()if fail then error("disk")end;return {h.intent}end;local a=Recovery.new(d);a.LoadPending();fail=true;assert(not a.LoadPending() and a.GetOperation("lost").status=="UNKNOWN")end)
 test("conflicting pending import atomic",function()local h,d=setup();local a=Recovery.new(d);a.LoadPending();h.intent.fence="8";assert(not a.LoadPending());a.Resolve("lost",h.done);assert(h.params[5]=="7")end)
 test("connection fail retains UNKNOWN",function()local h,d=setup();d.connect=function()return nil end;local a=Recovery.new(d);a.LoadPending();a.Resolve("lost",h.done);assert(h.result.status=="UNKNOWN"and h.result.code=="QUERY_CONNECTION_FAILED")end)
 test("connection failure after unload cannot notify",function()local h,d=setup();local a;d.connect=function()a.Close();return nil end;a=Recovery.new(d);a.LoadPending();a.Resolve("lost",h.done);assert(h.notified==0 and a.GetOperation("lost").status=="UNKNOWN")end)
 test("malformed receipt never success",function()local h,d=setup();local a=Recovery.new(d);a.LoadPending();a.Resolve("lost",h.done);h.reply({});assert(h.result.status=="UNKNOWN"and h.result.code=="INVALID_RECEIPT")end)
 test("late old connection error cannot close replacement",function()
  local h,d=setup();local b={};for k,v in pairs(h.intent)do b[k]=v end;b.operationId="second"
  d.loadPending=function()return {h.intent,b}end
  local serial,callbacks,closed=0,{},{}
  d.connect=function()serial=serial+1;local id=serial;return {SelectAsync=function(_,sql,cb)callbacks[#callbacks+1]=cb end,Close=function()closed[id]=(closed[id] or 0)+1 end}end
  local a=Recovery.new(d);a.LoadPending();a.Resolve("lost",h.done);a.Resolve("second",h.done)
  callbacks[1]({},"lost connection");a.Resolve("lost",h.done);assert(serial==2)
  callbacks[2]({},"late old error");assert(not closed[2]);callbacks[3]({h.receipt});assert(a.GetOperation("lost").status=="COMMITTED")
 end)
 test("explicit repeated query no write",function()local h,d=setup();local a=Recovery.new(d);a.LoadPending();a.Resolve("lost",h.done);h.reply({{outcome="ABSENT"}});a.Resolve("lost",h.done);h.reply({h.receipt});assert(h.calls==2 and h.result.status=="COMMITTED")end)
end
