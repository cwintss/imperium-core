-- SPDX-License-Identifier: MPL-2.0
-- Internal PostgreSQL journal protocol. No in-memory durability fallback.
local Journal={}
local keys={"operationId","characterId","accountId","holderId","fence","expectedVersion","payload","generation","authorizationId"}
local PREPARE="SELECT imperium_persistence.prepare_v1(CAST(:0 AS text),CAST(:1 AS bigint),CAST(:2 AS text),CAST(:3 AS text),CAST(:4 AS bigint),CAST(:5 AS bigint),CAST(:6 AS jsonb),CAST(:7 AS text),CAST(:8 AS text)) AS status"
local ACK="SELECT imperium_persistence.acknowledge_v1(CAST(:0 AS text),CAST(:1 AS bigint),CAST(:2 AS text),CAST(:3 AS text),CAST(:4 AS bigint),CAST(:5 AS bigint),CAST(:6 AS jsonb),CAST(:7 AS text),CAST(:8 AS text),CAST(:9 AS bigint)) AS status"
local function copy(e)local c={};for _,k in ipairs(keys)do c[k]=e[k]end;return c end
local function same(a,b)
 if not a then return false end
 for _,k in ipairs(keys)do if a[k]~=b[k]then return false end end
 return true
end
local function identity(v)return type(v)=="string"and #v>0 and #v<=128 and v:match("^[%w_-]+$")~=nil end
local function integer(v)return type(v)=="string"and v:match("^[1-9]%d*$")~=nil and (#v<19 or (#v==19 and v<="9223372036854775807"))end
local function valid(e)
 return type(e)=="table"and getmetatable(e)==nil and identity(e.operationId)and integer(e.characterId)and identity(e.accountId)and identity(e.holderId)and integer(e.fence)and integer(e.expectedVersion)and identity(e.generation)and identity(e.authorizationId)and type(e.payload)=="string"and #e.payload>=3 and #e.payload<=4194304
end
function Journal.new(deps)
 deps=deps or {}
 local connect,current,write,read=deps.connect,deps.isCurrent,deps.authorizeWrite,deps.authorizeRead
 local rememberPrepared=deps.rememberPrepared~=false
 local configured=type(connect)=="function"and type(current)=="function"and type(write)=="function"and type(read)=="function"
 local alive,db=true,nil
 local known={}
 -- Outstanding prepares hold the token. Completed UUIDs need no memory here.
 local prepareTokens=setmetatable({},{__mode="v"})
 local function allowed(policy,e)
  if not alive or not configured then return false end
  local ok,yes=pcall(policy,e and copy(e)or {action="LOAD_PENDING"});local good,now=pcall(current)
  return ok and yes==true and good and now==true and alive
 end
 local function getDb()
  if db then return db end
  local ok,h=pcall(connect);if not ok or not h then return nil end
  if not alive then pcall(function()h:Close()end);return nil end
  db=h;return h
 end
 local function call(sql,e,version,policy,done)
  if not allowed(policy,e)then done("UNKNOWN");return end
  local handle=getDb();if not handle then if allowed(policy,e)then done("UNKNOWN")end;return end
  local params={};for i,k in ipairs(keys)do params[i]=e[k]end;if version then params[10]=version end
  local finished=false
  local function finish(status)
   if finished then return end;finished=true
   if allowed(policy,e)then pcall(done,status)end
  end
  if not allowed(policy,e)then return end
  local ok=pcall(function()handle:SelectAsync(sql,function(rows,err)
   if finished or not alive then return end
   if err~=nil then if db==handle then db=nil end;pcall(function()handle:Close()end);finish("UNKNOWN");return end
   if type(rows)~="table"or #rows~=1 or type(rows[1])~="table"then finish("UNKNOWN");return end
   local status=rows[1].status
   if status=="DURABLE"or status=="RESOLVED"or status=="CONFLICT"then finish(status)else finish("UNKNOWN")end
  end,table.unpack(params))end)
  if not ok then finish("UNKNOWN")end
 end
 local service={}
 function service.Prepare(e,done)
  if type(done)~="function"then return false,"INVALID_CALLBACK"end
  if not valid(e)then pcall(done,"UNKNOWN");return false,"INVALID_ENVELOPE"end
  e=copy(e)
  local id,token=e.operationId
  if rememberPrepared then
   token=prepareTokens[id] or {}
   prepareTokens[id]=token
  end
  call(PREPARE,e,nil,write,function(status)
   if status=="DURABLE"and token and prepareTokens[id]==token then known[id]=e end
   done(status)
  end)
  return true
 end
 function service.LoadPending()
  if not allowed(read)then return nil,"JOURNAL_UNAUTHORIZED"end
  local handle=getDb();if not handle then return nil,"JOURNAL_UNAVAILABLE"end
  local ok,rows,err=pcall(function()return handle:Select("SELECT * FROM imperium_persistence.pending_v1()")end)
  if not allowed(read)then return nil,"JOURNAL_UNAUTHORIZED"end
  if not ok or err~=nil or type(rows)~="table"or #rows>256 then return nil,"JOURNAL_READ_FAILED"end
  local list,seen={},{}
  for _,row in ipairs(rows)do
   local e={operationId=row.operation_id,characterId=row.character_id,accountId=row.account_id,holderId=row.holder_id,fence=row.fence,expectedVersion=row.expected_version,payload=row.payload,generation=row.generation,authorizationId=row.authorization_id}
   if not valid(e)or seen[e.operationId]then return nil,"INVALID_PENDING"end
   seen[e.operationId]=true;list[#list+1]=e
  end
  for _,e in ipairs(list)do known[e.operationId]=copy(e)end
  return list
 end
 function service.Acknowledge(id,version,done)
  if type(done)~="function"then return false,"INVALID_CALLBACK"end
  local e=known[id]
  if not e or not integer(version)then pcall(done,"UNKNOWN");return false,"UNVERIFIED_OPERATION"end
  -- DB independently verifies receipt/history and immutable expectation before marking resolved.
  call(ACK,e,version,read,function(status)
   if status=="RESOLVED"and same(known[id],e)then
    known[id]=nil
    prepareTokens[id]=nil -- Ignore DURABLE responses dispatched before this ACK.
   end
   done(status)
  end)
  return true
 end
 function service.Close()
  if not alive then return false,"ALREADY_CLOSED"end;alive=false
  known={}
  prepareTokens=setmetatable({},{__mode="v"})
  if db then pcall(function()db:Close()end);db=nil end
  return true
 end
 return service
end
return Journal
