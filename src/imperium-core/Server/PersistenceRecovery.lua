-- SPDX-License-Identifier: MPL-2.0
-- Dormant read-only recovery. Never dispatches apply/save or treats absence as rollback.
local Recovery={}
local SQL="SELECT * FROM imperium_persistence.receipt_v1(CAST(:0 AS text),CAST(:1 AS bigint),CAST(:2 AS text),CAST(:3 AS text),CAST(:4 AS bigint),CAST(:5 AS bigint),CAST(:6 AS jsonb))"
local fields={"operationId","characterId","accountId","holderId","fence","expectedVersion","payload"}
local function identity(v)return type(v)=="string" and #v>0 and #v<=128 and v:match("^[%w_-]+$")~=nil end
local function integer(v)return type(v)=="string" and v:match("^[1-9]%d*$")~=nil and (#v<19 or (#v==19 and v<="9223372036854775807"))end
local function valid(e)
 if type(e)~="table" or getmetatable(e)~=nil then return false end
 return identity(e.operationId) and integer(e.characterId) and identity(e.accountId) and identity(e.holderId) and integer(e.fence) and integer(e.expectedVersion) and type(e.payload)=="string" and #e.payload>=3 and #e.payload<=4194304
end
local function nextVersion(v)
 local out,carry={},1
 for i=#v,1,-1 do local n=tonumber(v:sub(i,i))+carry;out[i]=tostring(n%10);carry=n//10 end
 return (carry==1 and "1" or "")..table.concat(out)
end
local function snapshot(r)return {operationId=r.e.operationId,status=r.status,code=r.code,resultVersion=r.resultVersion}end
function Recovery.new(deps)
 deps=deps or {}
 local load,authorize,current,connect,schedule,cancel=deps.loadPending,deps.authorizeRead,deps.isCurrent,deps.connect,deps.schedule,deps.cancel
 local configured=true
 for _,k in ipairs({"loadPending","authorizeRead","isCurrent","connect","schedule","cancel"})do if type(deps[k])~="function"then configured=false end end
 local alive,db=true,nil
 local records={}
 local function allowed(e)
  if not alive or not configured then return false end
  local scope={operationId=e.operationId,characterId=e.characterId,accountId=e.accountId}
  local ok,yes=pcall(authorize,scope);local good,now=pcall(current)
  return ok and yes==true and good and now==true and alive
 end
 local service={}
 function service.LoadPending()
  if not alive then return false,"RECOVERY_CLOSED"end
  if not configured then return false,"NOT_CONFIGURED"end
  local ok,list=pcall(load)
  if not ok or type(list)~="table" or getmetatable(list)~=nil then return false,"PENDING_READ_FAILED"end
  local candidates,count={},0
  for _,r in pairs(records)do count=count+1 end
  for i,e in pairs(list)do
   if math.type(i)~="integer" or i<1 or not valid(e) then return false,"INVALID_PENDING"end
   local previous=candidates[e.operationId] or (records[e.operationId] and records[e.operationId].e)
   if previous then for _,k in ipairs(fields)do if previous[k]~=e[k]then return false,"PENDING_CONFLICT"end end
   else count=count+1 end
   if count>256 then return false,"CAPACITY_REACHED"end
   local copy={};for _,k in ipairs(fields)do copy[k]=e[k]end;candidates[e.operationId]=copy
  end
  -- All input checked before modifying tracked state. Loading never writes character data.
  for id,e in pairs(candidates)do if not records[id]then records[id]={e=e,status="UNKNOWN",code="PENDING_RELOADED"}end end
  return true
 end
 function service.GetOperation(id)
  local r=records[id];if not r then return nil,"NOT_FOUND_NOT_TERMINAL"end;return snapshot(r)
 end
 function service.Resolve(id,done)
  local r=records[id]
  if not alive then return nil,"RECOVERY_CLOSED"end
  if not r then return nil,"NOT_FOUND_NOT_TERMINAL"end
  if type(done)~="function" then return nil,"INVALID_CALLBACK"end
  if not allowed(r.e)then return nil,"RECOVERY_UNAUTHORIZED"end
  if r.status=="COMMITTED" or r.busy then return snapshot(r)end
  local e=r.e
  local function finish(attempt,code,receipt,notify)
   if attempt.finished then return end
   attempt.finished=true
   if attempt.timer then pcall(cancel,attempt.timer)end
   r.busy=nil;r.attempt=nil;r.code=code
   if receipt then r.status="COMMITTED";r.resultVersion=receipt.result_version end
   local callback=attempt.done;attempt.done=nil
   if notify and callback then pcall(callback,snapshot(r))end
  end
  if not db then local ok,handle=pcall(connect);if not ok or not handle then r.code="QUERY_CONNECTION_FAILED";if allowed(e)then pcall(done,snapshot(r))end;return snapshot(r)end
   if not alive then pcall(function()handle:Close()end);return nil,"RECOVERY_CLOSED"end;db=handle end
  if not allowed(e)then return nil,"RECOVERY_UNAUTHORIZED"end
  local a={done=done};r.busy=true;r.attempt=a;r.code="QUERY_PENDING"
  local armed,timer=pcall(schedule,function()finish(a,"QUERY_TIMEOUT",nil,allowed(e))end,5000)
  if not armed or timer==nil then finish(a,"TIMER_UNAVAILABLE",nil,allowed(e));return snapshot(r)end
  a.timer=timer
  if a.finished then pcall(cancel,timer);return snapshot(r)end
  local queryHandle=db
  local sent=pcall(function()queryHandle:SelectAsync(SQL,function(rows,err)
   if a.finished then return end
   if not allowed(e)then finish(a,"STALE_CONTEXT",nil,false);return end
   if err~=nil then
    if db==queryHandle then db=nil end
    pcall(function()queryHandle:Close()end)
    finish(a,"QUERY_ERROR",nil,true);return
   end
   if type(rows)~="table"or #rows~=1 or type(rows[1])~="table"then finish(a,"INVALID_RECEIPT",nil,true);return end
   local x=rows[1]
   if x.outcome=="ABSENT"then finish(a,"RECEIPT_ABSENT",nil,true);return end
   local match=x.outcome=="MATCH" and x.operation_id==e.operationId and x.character_id==e.characterId and x.account_id==e.accountId and x.holder_id==e.holderId and x.fence==e.fence and x.expected_version==e.expectedVersion and x.payload_matches=="MATCHED" and x.integrity_verified=="VERIFIED" and integer(x.result_version) and x.result_version==nextVersion(e.expectedVersion)
   if match then finish(a,"RECEIPT_VERIFIED",x,true)else finish(a,"RECEIPT_MISMATCH",nil,true)end
  end,e.operationId,e.characterId,e.accountId,e.holderId,e.fence,e.expectedVersion,e.payload)end)
  if not sent then finish(a,"QUERY_DISPATCH_ERROR",nil,allowed(e))end
  return snapshot(r)
 end
 function service.Close()
  if not alive then return false,"ALREADY_CLOSED"end;alive=false
  for _,r in pairs(records)do
   local a=r.attempt
   if a and not a.finished then a.finished=true;a.done=nil;if a.timer then pcall(cancel,a.timer)end;r.attempt=nil;r.busy=nil;r.code="RECOVERY_CLOSED"end
  end
  if db then pcall(function()db:Close()end);db=nil end
  return true
 end
 return service
end
return Recovery