-- SPDX-License-Identifier: MPL-2.0
-- Dormant operator-scoped reconciliation. No apply/save, new authorization or admission changes.
local Reconciliation={}
local LOAD="SELECT * FROM imperium_reconciliation.load_v1()"
local SQL="SELECT * FROM imperium_reconciliation.resolve_v1(CAST(:0 AS text),CAST(:1 AS bigint),CAST(:2 AS text),CAST(:3 AS text),CAST(:4 AS bigint),CAST(:5 AS bigint),CAST(:6 AS jsonb),CAST(:7 AS text),CAST(:8 AS text),CAST(:9 AS bigint))"
local fields={"operationId","characterId","accountId","holderId","fence","expectedVersion","payload","generation","authorizationId"}
local function identity(v)return type(v)=="string"and #v>0 and #v<=128 and v:match("^[%w_-]+$")~=nil end
local function integer(v)return type(v)=="string"and v:match("^[1-9]%d*$")~=nil and(#v<19 or(#v==19 and v<="9223372036854775807"))end
local function plain(v)return type(v)=="table"and getmetatable(v)==nil end
local function valid(e)return plain(e)and identity(e.operationId)and integer(e.characterId)and identity(e.accountId)and identity(e.holderId)and integer(e.fence)and integer(e.expectedVersion)and identity(e.generation)and identity(e.authorizationId)and type(e.payload)=="string"and #e.payload>=3 and #e.payload<=4194304 end
local function clone(e)local out={};for _,k in ipairs(fields)do out[k]=e[k]end;return out end
local function nextVersion(v)local out,carry={},1;for i=#v,1,-1 do local n=tonumber(v:sub(i,i))+carry;out[i]=tostring(n%10);carry=n//10 end;return(carry==1 and"1"or"")..table.concat(out)end
local function snapshot(r)return {operationId=r.e.operationId,status=r.status,code=r.code,resultVersion=r.version,writerState=r.writer,operatorRequired=r.operator}end
function Reconciliation.new(Recovery,deps)
 deps=deps or {};local connect,policy,state,generation,schedule,cancel=deps.connect,deps.authorizeReconcile,deps.isCurrent,deps.getGeneration,deps.schedule,deps.cancel
 local configured=type(Recovery)=="table"and type(Recovery.new)=="function"
 for _,k in ipairs({"connect","authorizeReconcile","isCurrent","getGeneration","schedule","cancel"})do if type(deps[k])~="function"then configured=false end end
 local captured;if configured then local ok,g=pcall(generation);if ok and identity(g)then captured=g else configured=false end end
 local alive,revoked,db=true,false,nil;local records={};local imported={}
 local function current()
  if not alive or revoked or not configured then return false end
  local ok,yes=pcall(function()return state()==true and generation()==captured end)
  if not ok or not yes then revoked=true;return false end;return true
 end
 local function allowed(e)
  if not current()then return false end
  local ok,yes=pcall(policy,clone(e));return ok and yes==true and current()
 end
 local function handle()
  if db then return db end
  local ok,h=pcall(connect);if not ok or not h then return nil end
  if not current()then pcall(function()h:Close()end);return nil end;db=h;return h
 end
 local recovery=Recovery and type(Recovery.new)=="function"and Recovery.new({loadPending=function()return imported end,
  authorizeRead=function(scope)local r=records[scope.operationId];return r and allowed(r.e)or false end,
  isCurrent=current,connect=connect,schedule=schedule,cancel=cancel})or nil
 local service={}
 function service.LoadPending()
  if not current()then return false,"NOT_CONFIGURED"end
  -- No unscoped global enumeration without explicit operator policy.
  local ok,yes=pcall(policy,{action="LOAD_PENDING"});if not ok or yes~=true then return false,"RECONCILIATION_UNAUTHORIZED"end
  local h=handle();if not h then return false,"PENDING_READ_FAILED"end
  local opened,rows,err=pcall(function()return h:Select(LOAD)end)
  if not opened or err~=nil or not plain(rows)or #rows>256 or not current()then return false,"PENDING_READ_FAILED"end
  local candidates,count={},0;for _ in pairs(records)do count=count+1 end
  for k,row in pairs(rows)do
   if math.type(k)~="integer"or k<1 or not plain(row)then return false,"INVALID_PENDING"end
   local e={operationId=row.operation_id,characterId=row.character_id,accountId=row.account_id,holderId=row.holder_id,fence=row.fence,expectedVersion=row.expected_version,payload=row.payload,generation=row.generation,authorizationId=row.authorization_id}
   if not valid(e)then return false,"INVALID_PENDING"end
   local previous=candidates[e.operationId]or(records[e.operationId]and records[e.operationId].e)
   if previous then for _,f in ipairs(fields)do if previous[f]~=e[f]then return false,"PENDING_CONFLICT"end end else count=count+1 end
   if count>256 then return false,"CAPACITY_REACHED"end;candidates[e.operationId]=e
  end
  imported={}
  for id,e in pairs(candidates)do if not records[id]then records[id]={e=e,status="UNKNOWN",code="PENDING_RELOADED",operator=true}end end
  for _,r in pairs(records)do imported[#imported+1]=clone(r.e)end
  return recovery.LoadPending()
 end
 function service.GetOperation(id)local r=records[id];if not r then return nil,"NOT_FOUND_NOT_TERMINAL"end;return snapshot(r)end
 function service.Reconcile(id,done)
  local r=records[id]
  if not current()then return nil,"RECONCILIATION_UNAVAILABLE"end
  if not r then return nil,"NOT_FOUND_NOT_TERMINAL"end
  if type(done)~="function"then return nil,"INVALID_CALLBACK"end
  if not allowed(r.e)then return nil,"RECONCILIATION_UNAUTHORIZED"end
  if r.status=="RESOLVED"or r.attempt then return snapshot(r)end
  local a={done=done};r.attempt=a;r.code="RECOVERY_PENDING"
  local function finish(code,result)
   if a.finished or r.attempt~=a then return end;a.finished=true;r.attempt=nil
   if a.timer then pcall(cancel,a.timer)end
   r.code=code;r.operator=true
   if result then r.status="RESOLVED";r.version=result.result_version;r.writer=result.writer_state;r.operator=r.writer~="REVOKED"end
   local notify=a.done;a.done=nil;if allowed(r.e)and notify then pcall(notify,snapshot(r))end
  end
  local function recovered(outcome)
   if a.received or a.finished then return end;a.received=true
   if not allowed(r.e)then finish("STALE_CONTEXT");return end
   if not plain(outcome)or outcome.status~="COMMITTED"or not integer(outcome.resultVersion)or outcome.resultVersion~=nextVersion(r.e.expectedVersion)then finish(plain(outcome)and outcome.code or"INVALID_RECEIPT");return end
   local h=handle();if not h then finish("RECONCILE_CONNECTION_FAILED");return end
   local armed,timer=pcall(schedule,function()finish("RECONCILE_TIMEOUT")end,5000)
   if not armed or timer==nil then finish("TIMER_UNAVAILABLE");return end;a.timer=timer
   if a.finished then pcall(cancel,timer);return end
   local p={};for i,f in ipairs(fields)do p[i]=r.e[f]end;p[10]=outcome.resultVersion;r.code="RECONCILE_PENDING"
   local queryHandle=h
   local sent=pcall(function()h:SelectAsync(SQL,function(rows,err)
    if a.finished or r.attempt~=a then return end
    if not allowed(r.e)then finish("STALE_CONTEXT");return end
    if err~=nil then if db==queryHandle then db=nil end;pcall(function()queryHandle:Close()end);finish("RECONCILE_QUERY_ERROR");return end
    if not plain(rows)or #rows~=1 or not plain(rows[1])then finish("INVALID_RECONCILIATION");return end
    local x=rows[1]
    if x.status=="RESOLVED"and x.operation_id==id and x.character_id==r.e.characterId and x.result_version==outcome.resultVersion and
      (x.code=="RECONCILED"or x.code=="ALREADY_RECONCILED"or x.code=="DIRTY_PENDING")and(x.writer_state=="REVOKED"or x.writer_state=="DIRTY"or x.writer_state=="HELD")then finish(x.code,x)
    elseif x.status=="UNKNOWN"and type(x.code)=="string"and x.code:match("^[A-Z_]+$")then finish(x.code)
    else finish("INVALID_RECONCILIATION")end
   end,table.unpack(p))end)
   if not sent then finish("RECONCILE_DISPATCH_ERROR")end
  end
  local ok,outcome,code=pcall(recovery.Resolve,id,recovered)
  if not ok then finish("RECOVERY_ERROR")elseif not outcome then finish(code or"RECOVERY_ERROR")elseif outcome.status=="COMMITTED"and not a.received then recovered(outcome)end
  return snapshot(r)
 end
 function service.Close()
  if not alive then return false,"ALREADY_CLOSED"end;alive=false
  for _,r in pairs(records)do local a=r.attempt;if a then a.finished=true;a.done=nil;if a.timer then pcall(cancel,a.timer)end;r.attempt=nil;r.code="RECONCILIATION_CLOSED"end end
  if recovery then recovery.Close()end;if db then pcall(function()db:Close()end);db=nil end;return true
 end
 return service
end
return Reconciliation
