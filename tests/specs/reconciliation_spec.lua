-- SPDX-License-Identifier: MPL-2.0
local dir=arg[0]:match("^(.*[/\\])")or"./";local root=dir.."../src/imperium-core/Server/"
local Coordinator=assert(loadfile(root.."PersistenceReconciliation.lua"))();local Recovery=assert(loadfile(root.."PersistenceRecovery.lua"))()
local function setup()
 local h={current=true,generation="recon-1",authorized=true,receipts=0,resolves=0,closes=0,timers={},sqlReplies={}}
 h.envelope={operation_id="op",character_id="10",account_id="acct-a",holder_id="old-holder",fence="8",expected_version="1",payload='{"schema":1,"value":110}',generation="old-gen",authorization_id="old-activation"}
 h.rows={h.envelope}
 function h.receipt()local e=h.envelope;return {outcome="MATCH",operation_id=e.operation_id,character_id=e.character_id,account_id=e.account_id,holder_id=e.holder_id,fence=e.fence,expected_version=e.expected_version,payload_matches="MATCHED",integrity_verified="VERIFIED",result_version="2"}end
 function h.result()return {status="RESOLVED",code="RECONCILED",writer_state="REVOKED",operation_id="op",character_id="10",result_version="2"}end
 h.deps={getGeneration=function()return h.generation end,isCurrent=function()return h.current end,authorizeReconcile=function()return h.authorized end,
  schedule=function(fn)h.timers[#h.timers+1]=fn;return #h.timers end,cancel=function()end,
  connect=function()return {Select=function(_,sql)assert(sql:find("imperium_reconciliation.load_v1",1,true));if h.loadError then return {},"private"end;return h.rows end,
   SelectAsync=function(_,sql,done,...)
    local p=table.pack(...);assert(p[1]=="op"and p[2]=="10")
    if sql:find("receipt_v1",1,true)then h.receipts=h.receipts+1;h.receiptReply=done;if not h.deferReceipt then done({h.receipt()})end
    else assert(sql:find("imperium_reconciliation.resolve_v1",1,true)and p.n==10 and p[8]=="old-gen"and p[9]=="old-activation"and p[10]=="2");h.resolves=h.resolves+1;h.sqlReplies[#h.sqlReplies+1]=done;if not h.deferSQL then done({h.result()})end end
   end,Close=function()h.closes=h.closes+1 end}end}
 h.service=Coordinator.new(Recovery,h.deps)
 function h.load()assert(h.service.LoadPending())end
 function h.run()h.value=nil;h.service.Reconcile("op",function(v)h.value=v end)end
 return h
end
return function(t)
 local function test(n,f)t:test("reconciliation "..n,f)end
 test("verified receipt and durable proof resolve without apply",function()local h=setup();h.load();h.run();assert(h.value.status=="RESOLVED"and h.value.writerState=="REVOKED"and not h.value.operatorRequired and h.receipts==1 and h.resolves==1)end)
 test("load is not evidence of completion",function()local h=setup();h.load();assert(h.service.GetOperation("op").status=="UNKNOWN"and h.resolves==0)end)
 test("no receipt remains UNKNOWN and never marks pending",function()local h=setup();h.receipt=function()return {outcome="ABSENT"}end;h.load();h.run();assert(h.value.status=="UNKNOWN"and h.value.code=="RECEIPT_ABSENT"and h.value.operatorRequired and h.resolves==0)end)
 for _,field in ipairs({"account_id","character_id","holder_id","fence","expected_version","payload_matches","integrity_verified","result_version"})do test("mismatched receipt "..field,function()local h=setup();local receipt=h.receipt;h.receipt=function()local r=receipt();r[field]="wrong";return r end;h.load();h.run();assert(h.value.status=="UNKNOWN"and h.resolves==0)end)end
 for _,code in ipairs({"HEAD_MISMATCH","HEAD_INCOMPLETE","RECEIPT_MISMATCH","WRITER_NOT_REVOKED","PENDING_MISMATCH"})do test("DB operator condition "..code,function()local h=setup();h.result=function()return {status="UNKNOWN",code=code}end;h.load();h.run();assert(h.value.status=="UNKNOWN"and h.value.operatorRequired and h.value.code==code)end)end
 test("resolved operation does not imply clean writer",function()local h=setup();h.result=function()return {status="RESOLVED",code="DIRTY_PENDING",writer_state="DIRTY",operation_id="op",character_id="10",result_version="2"}end;h.load();h.run();assert(h.value.status=="RESOLVED"and h.value.writerState=="DIRTY"and h.value.operatorRequired)end)
 test("same operation no repeat mutation",function()local h=setup();h.load();h.run();local result=h.service.Reconcile("op",function()error("SECOND_CALLBACK")end);assert(result.status=="RESOLVED"and h.receipts==1 and h.resolves==1)end)
 test("inflight duplicate coalesced",function()local h=setup();h.deferReceipt=true;h.load();h.run();h.service.Reconcile("op",function()error("DUPLICATE_CALLBACK")end);assert(h.receipts==1);h.receiptReply({h.receipt()});assert(h.value.status=="RESOLVED"and h.resolves==1)end)
 test("DB marking error preserves UNKNOWN",function()local h=setup();h.deferSQL=true;h.load();h.run();h.sqlReplies[1]({},"private-password");assert(h.value.status=="UNKNOWN"and h.value.code=="RECONCILE_QUERY_ERROR"and h.closes==1)end)
 test("receipt connection error cannot mark",function()local h=setup();h.deferReceipt=true;h.load();h.run();h.receiptReply({},"private");assert(h.value.status=="UNKNOWN"and h.value.code=="QUERY_ERROR"and h.resolves==0)end)
 test("late old SQL callback cannot overwrite newer resolved state",function()local h=setup();h.deferSQL=true;h.load();h.run();local timeout=h.timers[#h.timers];timeout();assert(h.value.status=="UNKNOWN");h.run();h.sqlReplies[2]({h.result()});assert(h.value.status=="RESOLVED");h.sqlReplies[1]({},"old-connection-error");assert(h.service.GetOperation("op").status=="RESOLVED"and h.closes==0)end)
 test("late generation callback suppressed permanently",function()local h=setup();h.deferSQL=true;h.load();h.run();h.generation="recon-2";h.sqlReplies[1]({h.result()});assert(not h.value and h.service.GetOperation("op").status=="UNKNOWN");h.generation="recon-1";assert(not h.service.Reconcile("op",function()end))end)
 test("runtime current false prevents reconciliation",function()local h=setup();h.load();h.current=false;assert(not h.service.Reconcile("op",function()end)and h.resolves==0)end)
 test("Close clears old callbacks and handles",function()local h=setup();h.deferReceipt=true;h.load();h.run();assert(h.service.Close());h.receiptReply({h.receipt()});assert(not h.value and h.resolves==0 and h.closes==2 and not h.service.Close())end)
 test("policy revocation before SQL cannot mutate",function()local h=setup();h.deferReceipt=true;h.load();h.run();h.authorized=false;h.receiptReply({h.receipt()});assert(h.resolves==0 and not h.value)end)
 test("reload with durable resolved proof is reverified",function()local h=setup();h.load();h.run();h.service.Close();local s=Coordinator.new(Recovery,h.deps);assert(s.LoadPending());assert(s.GetOperation("op").status=="UNKNOWN");local value;s.Reconcile("op",function(v)value=v end);assert(value.status=="RESOLVED"and h.resolves==2)end)
 test("invalid durable pending rejected atomically",function()local h=setup();h.rows={h.envelope,{operation_id="bad"}};assert(not h.service.LoadPending()and not h.service.GetOperation("op"))end)
 test("changed generation of durable envelope is conflict",function()local h=setup();h.load();h.envelope.generation="other";local ok,code=h.service.LoadPending();assert(not ok and code=="PENDING_CONFLICT")end)
 test("unrecognized SQL success cannot resolve",function()local h=setup();h.result=function()return {status="OK"}end;h.load();h.run();assert(h.value.status=="UNKNOWN"and h.value.code=="INVALID_RECONCILIATION")end)
 test("wrong result version cannot resolve",function()local h=setup();local original=h.result;h.result=function()local r=original();r.result_version="3";return r end;h.load();h.run();assert(h.value.status=="UNKNOWN")end)
 test("load error is not empty list",function()local h=setup();h.loadError=true;local ok,code=h.service.LoadPending();assert(not ok and code=="PENDING_READ_FAILED")end)
 test("missing policy and dependencies fail closed",function()local s=Coordinator.new(Recovery);assert(not s.LoadPending()and not s.Reconcile("op",function()end))end)
 test("unauthorized global load rejected",function()local h=setup();h.authorized=false;local ok,code=h.service.LoadPending();assert(not ok and code=="RECONCILIATION_UNAUTHORIZED")end)
 test("snapshots cannot alter private state or expose payload",function()local h=setup();h.load();local r=h.service.GetOperation("op");r.status="RESOLVED";assert(h.service.GetOperation("op").status=="UNKNOWN"and r.payload==nil and r.accountId==nil)end)
 test("no apply, clear or admission interface",function()local h=setup();assert(not h.service.Submit and not h.service.Activate and not h.service.ClearDirty)end)
end
