-- SPDX-License-Identifier: MPL-2.0
-- Internal, dormant composition component. No Remote endpoints, client claims or bootstrap activation.
local Writer={}
local function id(v)return type(v)=="string"and #v>0 and #v<=128 and v:match("^[%w_-]+$")~=nil end
local function number(v)return type(v)=="string"and v:match("^[1-9]%d*$")~=nil and(#v<19 or(#v==19 and v<="9223372036854775807"))end
local function uuid(v)return type(v)=="string"and #v==36 and v:match("^%x%x%x%x%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%x%x%x%x%x%x%x%x$")~=nil end
local function native(v)return type(v)=="string"and #v>0 and #v<=256 and not v:find("%c")end
local function plain(v)return type(v)=="table"and getmetatable(v)==nil end
local function copy(c)return {engineAccountId=c.engineAccountId,sessionId=c.sessionId,holderId=c.holderId,generation=c.generation}end
local MAP="SELECT * FROM imperium_writer.map_v1(CAST(:0 AS text))"
local OPEN="SELECT * FROM imperium_writer.open_v1()"
-- Runs only on the dedicated pool_size=1 liveness handle; its backend keeps the runtime lock.
local OPEN_LIVE="SELECT * FROM imperium_writer.open_v2()"
local ACTIVATE="SELECT * FROM imperium_writer.activate_v1(CAST(:0 AS uuid),CAST(:1 AS uuid),CAST(:2 AS text),CAST(:3 AS bigint),CAST(:4 AS text),CAST(:5 AS text),CAST(:6 AS text))"
local VALID="SELECT CASE WHEN imperium_writer.valid_v1(CAST(:0 AS uuid),CAST(:1 AS uuid),CAST(:2 AS text),CAST(:3 AS bigint),CAST(:4 AS text),CAST(:5 AS text),CAST(:6 AS text),CAST(:7 AS bigint),CAST(:8 AS text)) THEN 'VALID' ELSE 'INVALID' END AS status"
local REVOKE="SELECT imperium_writer.revoke_v1(CAST(:0 AS uuid),CAST(:1 AS uuid),CAST(:2 AS text)) AS status"
local CLOSE="SELECT imperium_writer.close_v1(CAST(:0 AS uuid),CAST(:1 AS uuid)) AS status"
local INSPECT="SELECT * FROM imperium_ownership.inspect_v1(CAST(:0 AS text),CAST(:1 AS bigint))"
-- Exact previous Adapter/Journal SQL. Anything else is rejected, never forwarded as arbitrary SQL.
local OLD_APPLY="SELECT imperium_persistence.apply_v1(CAST(:0 AS text),CAST(:1 AS bigint),CAST(:2 AS text),CAST(:3 AS text),CAST(:4 AS bigint),CAST(:5 AS bigint),CAST(:6 AS jsonb)) AS status"
local OLD_PREPARE="SELECT imperium_persistence.prepare_v1(CAST(:0 AS text),CAST(:1 AS bigint),CAST(:2 AS text),CAST(:3 AS text),CAST(:4 AS bigint),CAST(:5 AS bigint),CAST(:6 AS jsonb),CAST(:7 AS text),CAST(:8 AS text)) AS status"
local ARGS="CAST(:0 AS uuid),CAST(:1 AS uuid),CAST(:2 AS text),CAST(:3 AS text),CAST(:4 AS bigint),CAST(:5 AS text),CAST(:6 AS text),CAST(:7 AS bigint),CAST(:8 AS bigint),CAST(:9 AS jsonb),CAST(:10 AS text),CAST(:11 AS text)"
local PREPARE="SELECT imperium_writer.prepare_v2("..ARGS..") AS status"
local APPLY="SELECT imperium_writer.apply_v2("..ARGS..") AS status"
function Writer.new(deps)
    deps=deps or {};local resolve,connect=deps.resolveIdentity,deps.connect
    local connectLiveness=deps.connectLiveness;local liveness
    local moduleData = deps.moduleData
    -- CharacterDocument service (0022). Mutually exclusive with the M5 lab moduleData path.
    local document = deps.document
    local configured=type(resolve)=="function"and type(connect)=="function"
        and(connectLiveness==nil or type(connectLiveness)=="function")
        and(document==nil or (type(document)=="table" and type(document.Decode)=="function" and moduleData==nil))
    local alive,db=true,nil;local runtime,proof
    local started=false;local sessions={};local entries={};local revoked={}
    local function context(session)
        if not alive or not configured or type(session)~="string"then return nil end
        local ok,c=pcall(resolve,session)
        if not ok or not plain(c)or c.sessionId~=session or not native(c.engineAccountId)or not id(c.holderId)or not id(c.generation)then return nil end
        return copy(c)
    end
    local function current(c)
        local now=context(c.sessionId);if not now or revoked[c.sessionId]then return false end
        for _,k in ipairs({"engineAccountId","sessionId","holderId","generation"})do if c[k]~=now[k]then return false end end
        return true
    end
    local function handle()
        if db then return db end
        local ok,h=pcall(connect);if not ok or not h then return nil end
        if not alive then pcall(function()h:Close()end);return nil end;db=h;return h
    end
    local function query(sql,...)
        local h=handle();if not h then return nil end
        local ok,rows,err=pcall(h.Select,h,sql,...)
        if not ok or err~=nil or not plain(rows)or #rows~=1 or not plain(rows[1])then return nil end
        local n=0;for k in pairs(rows)do if k~=1 then return nil end;n=n+1 end
        return n==1 and rows[1]or nil
    end
    local function key(session,char)return session.."/"..char end
    local service={}
    local validate
    function service.Start()
        if not alive or not configured then return false,"NOT_CONFIGURED"end
        if started then return false,"ALREADY_STARTED"end
        -- Never silently open a second incarnation after an uncertain response.
        started=true
        local row
        if connectLiveness then
            local ok,h=pcall(connectLiveness);if not ok or not h then return false,"UNKNOWN"end
            local good,rows,err=pcall(h.Select,h,OPEN_LIVE)
            row=good and err==nil and plain(rows)and #rows==1 and plain(rows[1])and rows[1]or nil
            if not row or not number(row.liveness_key)or not alive then
                -- Dropping the backend releases any lock a lost commit may have taken.
                pcall(function()h:Close()end);return false,"UNKNOWN"
            end
            liveness=h
        else
            row=query(OPEN)
        end
        if not row or not uuid(row.runtime_id)or not uuid(row.runtime_proof)or not alive then
            if liveness then pcall(function()liveness:Close()end);liveness=nil end
            return false,"UNKNOWN"
        end
        runtime,proof=row.runtime_id,row.runtime_proof;return true
    end
    function service.MapAccount(session)
        local c=context(session);if not c or revoked[session]then return nil,"IDENTITY_REQUIRED"end
        if not runtime then return nil,"NOT_STARTED"end
        local row=query(MAP,c.engineAccountId)
        if not current(c)then return nil,"STALE_IDENTITY"end
        if not row then return nil,"UNKNOWN"end
        if row.status~="MAPPED"or not id(row.account_id)then return nil,"REJECTED"end
        sessions[session]=copy(c)
        return {accountId=row.account_id,status="MAPPED"}
    end
    -- Only a mapped, still-current server binding can create or read a character.
    local preparedCreates = {}
    local function characterQuery(sql, session, ...)
        local binding = sessions[session]
        if not binding or not current(binding) then return nil, "IDENTITY_REQUIRED" end
        local row = query(sql, runtime, proof, binding.engineAccountId, session, ...)
        if not row or not current(binding) then return nil, "UNKNOWN" end
        return row
    end
    local creationScope = "CAST(:0 AS uuid),CAST(:1 AS uuid),CAST(:2 AS text),CAST(:3 AS text)"
    local creationBinding = creationScope .. ",CAST(:4 AS text),CAST(:5 AS text)"
    function service.PrepareCharacterCreation(session, payload)
        if moduleData and moduleData.Independent then return nil, "MIGRATION_REQUIRED" end
        if moduleData then
            local valid, reason = moduleData.Validate(payload)
            if not valid then return nil, reason end
            payload = valid
        end
        if not plain(payload) or payload.schema ~= 1 or payload.value ~= 0 then return nil, "INVALID_PAYLOAD" end
        for field in pairs(payload) do
            if field ~= "schema" and field ~= "value" then return nil, "INVALID_PAYLOAD" end
        end
        local binding = sessions[session]
        if not binding or not current(binding) then return nil, "IDENTITY_REQUIRED" end
        preparedCreates[session] = nil
        local row, err = characterQuery(
            "SELECT * FROM imperium_writer.prepare_creation_v2(" .. creationBinding .. ",CAST(:6 AS jsonb))",
            session, binding.holderId, binding.generation, '{"schema":1,"value":0}')
        if not row then return nil, err end
        if row.status == "REJECTED" then return nil, "REJECTED" end
        if not uuid(row.operation_id) then return nil, "UNKNOWN" end
        if moduleData and not moduleData.IsCurrent() then return nil, "UNKNOWN" end
        if row.status == "DURABLE" then
            preparedCreates[session] = {operationId=row.operation_id, binding=binding}
        elseif row.status ~= "RECOVERY_REQUIRED" then
            return nil, "UNKNOWN"
        end
        return {status=row.status, operationId=row.operation_id}
    end
    function service.RecoverCharacterCreation(session, operationId)
        if operationId ~= nil and not uuid(operationId) then return nil, "INVALID_OPERATION" end
        local base = "SELECT * FROM imperium_writer.recover_creation_v2(" .. creationScope
        local row, err
        if operationId then
            row, err = characterQuery(base .. ",CAST(:4 AS uuid))", session, operationId)
        else
            row, err = characterQuery(base .. ",NULL::uuid)", session)
        end
        if not row then return nil, err end
        if row.status == "REJECTED" then return nil, "REJECTED" end
        if row.status == "NOT_OBSERVED" then return {status="UNKNOWN", reason="NOT_OBSERVED"} end
        if not uuid(row.operation_id) or (operationId and row.operation_id ~= operationId:lower()) then
            return nil, "UNKNOWN"
        end
        if row.status == "VERIFIED" and number(row.character_id) then
            return {status="VERIFIED", operationId=row.operation_id, characterId=row.character_id}
        end
        if row.status == "CANCELED" then
            return {status="CANCELED", operationId=row.operation_id}
        end
        if row.status == "PENDING" or row.status == "INTEGRITY_UNVERIFIED" then
            return {status="UNKNOWN", reason=row.status, operationId=row.operation_id}
        end
        return nil, "UNKNOWN"
    end
    -- Resolve write uncertainty only with a locked PostgreSQL proof, never a timeout.
    function service.CloseOrphanCharacterCreation(session, operationId)
        if not uuid(operationId) then return nil, "INVALID_OPERATION" end
        local row, err = characterQuery(
            "SELECT * FROM imperium_writer.close_orphan_creation_v3(" .. creationScope .. ",CAST(:4 AS uuid))",
            session, operationId)
        if not row then return nil, err end
        if row.status == "VERIFIED" and number(row.character_id) then
            return {status="VERIFIED", operationId=operationId, characterId=row.character_id}
        end
        if row.status == "CANCELED" and (row.reason == "RUNTIME_CLOSED" or row.reason == "DB_RESTARTED") then
            return {status="CANCELED", operationId=operationId, reason=row.reason}
        end
        if row.status == "REJECTED" then return nil, "REJECTED" end
        if row.status == "UNKNOWN" and (row.reason == "LOCK_BUSY" or row.reason == "ORIGIN_ACTIVE"
            or row.reason == "NOT_OBSERVED" or row.reason == "SCOPE_CHANGED"
            or row.reason == "INTEGRITY_UNVERIFIED" or row.reason == "UNSAFE_TRANSACTION") then
            return {status="UNKNOWN", reason=row.reason}
        end
        return nil, "UNKNOWN"
    end
    function service.AcknowledgeCharacterCreation(session, operationId)
        if not uuid(operationId) then return nil, "INVALID_OPERATION" end
        local row, err = characterQuery("SELECT imperium_writer.ack_creation_v2(" .. creationScope .. ",CAST(:4 AS uuid)) AS status",
            session, operationId)
        if not row or row.status ~= "ACKNOWLEDGED" then return nil, err or "UNKNOWN" end
        if preparedCreates[session] and preparedCreates[session].operationId == operationId:lower() then
            preparedCreates[session] = nil
        end
        return true
    end
    function service.CreateCharacter(session, operationId)
        if moduleData and not moduleData.IsCurrent() then return nil, "MODULE_UNAVAILABLE" end
        if not uuid(operationId) then return nil, "INVALID_OPERATION" end
        local prepared = preparedCreates[session]
        if not prepared or prepared.operationId ~= operationId:lower() or not current(prepared.binding) then
            return nil, "DURABLE_INTENT_REQUIRED"
        end
        local binding = prepared.binding
        local row, err = characterQuery(
            "SELECT * FROM imperium_writer.dispatch_creation_v2(" .. creationBinding .. ",CAST(:6 AS uuid))",
            session, binding.holderId, binding.generation, operationId)
        if not row then return nil, err end
        if row.status == "REJECTED" then return nil, "REJECTED" end
        if moduleData and not moduleData.IsCurrent() then return nil, "UNKNOWN" end
        if (row.status == "CREATED" or row.status == "REPLAY") and number(row.character_id) then
            return {status=row.status, operationId=operationId, characterId=row.character_id}
        end
        return nil, "UNKNOWN"
    end
    function service.LoadCharacter(session, characterId)
        if not number(characterId) then return nil, "INVALID_CHARACTER" end
        if document then
            -- Production document path (0022). Structure was checked by SQL; modules re-check content.
            local row, err = characterQuery("SELECT * FROM imperium_writer.load_character_v3" ..
                "(CAST(:0 AS uuid),CAST(:1 AS uuid),CAST(:2 AS text),CAST(:3 AS text),CAST(:4 AS bigint))",
                session, characterId)
            if not row then return nil, err end
            if row.status == "DELETED" or row.status == "CORRUPT" or row.status == "UNSUPPORTED_SCHEMA" or row.status == "NOT_FOUND" then
                return nil, row.status
            end
            if row.status ~= "LOADED" or not number(row.character_version) or type(row.character_value) ~= "string"
                or not row.character_value:match("^%d+$") or #row.character_value > 6
                or (row.document ~= nil and type(row.document) ~= "string") then return nil, "UNKNOWN" end
            local decoded, reason = document.Decode(row.document)
            if not decoded then return nil, reason or "DOCUMENT_INVALID" end
            return {characterId=characterId, version=row.character_version,
                payload={schema=2, value=tonumber(row.character_value), document=decoded}}
        end
        local loader = moduleData and moduleData.Independent and "load_character_v2" or "load_character_v1"
        local row, err = characterQuery("SELECT * FROM imperium_writer." .. loader ..
            "(CAST(:0 AS uuid),CAST(:1 AS uuid),CAST(:2 AS text),CAST(:3 AS text),CAST(:4 AS bigint))",
            session, characterId)
        if not row then return nil, err end
        if row.status == "DELETED" or row.status == "CORRUPT" or row.status == "UNSUPPORTED_SCHEMA" or row.status == "NOT_FOUND" then
            return nil, row.status
        end
        if row.status ~= "LOADED" or not number(row.character_version) or type(row.character_value) ~= "string"
            or not row.character_value:match("^%d+$") or #row.character_value > 6 then return nil, "UNKNOWN" end
        local payload = {schema=1, value=tonumber(row.character_value)}
        if moduleData then
            local projected, reason = moduleData.Project(payload, row)
            if not projected then return nil, reason end
            payload = projected
        end
        return {characterId=characterId, version=row.character_version, payload=payload}
    end
    -- Explicitly enabled only in the trusted maintenance/test composition.
    if deps.enablePreflight == true then
        local reasons = {
            READY={V2_VERIFIED=true},
            CONVERTIBLE={V1_TO_V2=true},
            INPUT_REQUIRED={PROBE_POINTS_REQUIRED=true},
            BLOCKED={REQUIRED_BASE_INVALID=true,ROOT_SCHEMA_UNSUPPORTED=true,CHARACTER_INACTIVE=true,
                MODULE_SCHEMA_INVALID=true,REQUIRED_PROBE_MISSING=true,CONFLICTING_PERSISTED_EVIDENCE=true,
                NO_VERIFIED_SNAPSHOT=true,CONVERSION_UNPROVEN=true},
            UNKNOWN={NOT_OBSERVED=true,PROTECTION_BUSY=true,UNRESOLVED_WRITE=true,WRITER_ACTIVE=true,
                SNAPSHOT_SCAN_LIMIT=true,SNAPSHOT_UNOBSERVED=true,HEAD_PROOF_MISSING=true},
        }
        local probes = {ABSENT=true,V1=true,V2=true,INVALID=true}
        local snapshots = {NONE=true,LEGACY=true,OPTIONAL_ABSENT=true,V1=true,V2=true}
        local issues = {NONE=true,CORRUPTED=true,INCOMPATIBLE=true,CONTEXT_MISMATCH=true}
        local fits = {UNKNOWN=true,MIGRATION_REQUIRED=true,FORMAT_COMPATIBLE=true}

        function service.PreflightCharacter(session, characterId)
            if not number(characterId) or #characterId>10 or (#characterId==10 and characterId>"2147483647") then
                return {status="UNKNOWN",code="NOT_OBSERVED"}
            end
            local row, why = characterQuery(
                "SELECT * FROM imperium_writer.preflight_v1(CAST(:0 AS uuid),CAST(:1 AS uuid),CAST(:2 AS text),CAST(:3 AS text),CAST(:4 AS int))",
                session,characterId)
            if not row then
                return {status="UNKNOWN",code=why=="IDENTITY_REQUIRED" and "NOT_OBSERVED" or "RESULT_UNAVAILABLE"}
            end
            local allowed = reasons[row.status]
            if not allowed or not allowed[row.reason] then
                return {status="UNKNOWN",code="RESULT_UNAVAILABLE"}
            end
            local result = {status=row.status,code=row.reason}
            if row.character_version ~= nil then
                if not number(row.character_version) or not number(row.fence) or not number(row.ownership_version)
                    or not probes[row.probe_state] or not snapshots[row.snapshot_state] or not issues[row.newer_issue]
                    or not fits[row.restore_fit] then
                    return {status="UNKNOWN",code="RESULT_UNAVAILABLE"}
                end
                result.observation = {version=row.character_version,fence=row.fence,ownershipVersion=row.ownership_version}
                result.probeState, result.snapshotState = row.probe_state, row.snapshot_state
                result.newerSnapshotIssue, result.restoreFit = row.newer_issue, row.restore_fit
            elseif row.status~="UNKNOWN" and row.status~="BLOCKED" then
                return {status="UNKNOWN",code="RESULT_UNAVAILABLE"}
            end
            return result
        end
    end
    if deps.enableModuleMigrationPlans == true then
        function service.ReviewModuleMigration(session, characterId)
            return characterQuery(
                "SELECT r.*, gen_random_uuid()::text AS plan_id, (floor(extract(epoch FROM clock_timestamp()))::bigint+300)::text AS expires_at "
                .. "FROM imperium_writer.module_migration_review_v1(CAST(:0 AS uuid),CAST(:1 AS uuid),CAST(:2 AS text),CAST(:3 AS text),CAST(:4 AS int)) r",
                session,characterId)
        end

        -- Credentials stay within this trusted composition callback. They never enter the plan/view.
        function service.AuditModuleMigrationApproval(session, submit)
            local binding = sessions[session]
            if not binding or not current(binding) or not runtime then return nil,"STALE" end
            local ok,row,reason = pcall(submit,runtime,proof,binding.engineAccountId,session,binding.holderId,binding.generation)
            if not ok or not current(binding) then return nil,"UNKNOWN" end
            return row,reason
        end
    end
    local selectionSerial=0
    function service.NextSelectionEpoch()
        if not alive or not runtime or selectionSerial==math.maxinteger then return nil end
        selectionSerial=selectionSerial+1
        return tostring(selectionSerial)
    end
    local function grant(e)
        return {accountId=e.accountId,characterId=e.characterId,sessionId=e.context.sessionId,holderId=e.context.holderId,
            generation=e.context.generation,fence=e.fence,authorizationId=e.activationId}
    end
    local function activate(session,char,epoch)
        local c=context(session)
        if not c or revoked[session]then return nil,"IDENTITY_REQUIRED"end
        if not number(char)then return nil,"INVALID_CHARACTER"end
        if not runtime then return nil,"NOT_STARTED"end
        local k=key(session,char);local prior=entries[k]
        if prior then
            if prior.epoch==epoch and prior.status=="ACTIVE"and service.ValidateActivation(c,grant(prior))then return grant(prior)end
            return nil,"UNKNOWN" -- Resolve, never silently allocate another activation.
        end
        -- Retain the same immutable scope before dispatch, even if response is lost.
        sessions[session]=copy(c)
        local e={status="UNKNOWN",context=copy(c),characterId=char,epoch=epoch};entries[k]=e
        local row
        if epoch then
            row=query(ACTIVATE:gsub("activate_v1","activate_selection_v1"):gsub("%)$",",CAST(:7 AS bigint))"),
                runtime,proof,c.engineAccountId,char,session,c.holderId,c.generation,epoch)
        else
            row=query(ACTIVATE,runtime,proof,c.engineAccountId,char,session,c.holderId,c.generation)
        end
        if not current(c) or e.blocked or entries[k]~=e then return nil,"UNKNOWN"end
        if not row then return nil,"UNKNOWN"end
        if row.status~="ACTIVE"or not id(row.account_id)or not uuid(row.activation_id)or not number(row.fence)then return nil,row.status=="REJECTED"and"REJECTED"or"UNKNOWN"end
        e.accountId,e.activationId,e.fence,e.status=row.account_id,row.activation_id,row.fence,"ACTIVE"
        return grant(e)
    end
    function service.Activate(session,char) return activate(session,char,nil) end
    function service.ActivateSelection(session,char,epoch)
        if not number(epoch) then return nil,"INVALID_SELECTION" end
        return activate(session,char,epoch)
    end
    function service.ReleaseSelection(session,char,epoch)
        if type(session)~="string" or not number(char) or not number(epoch) then return nil,"INVALID_SELECTION" end
        local k=key(session,char)
        local e=entries[k]
        if not alive or not runtime or not e or e.epoch~=epoch then return nil,"UNKNOWN" end
        e.blocked=true
        local sql="SELECT imperium_writer.release_selection_v1(CAST(:0 AS uuid),CAST(:1 AS uuid),CAST(:2 AS bigint),CAST(:3 AS text),CAST(:4 AS text),CAST(:5 AS text),CAST(:6 AS bigint)) AS status"
        local row=query(sql,runtime,proof,char,session,e.context.holderId,e.context.generation,epoch)
        if row and row.status=="RELEASED" then
            if entries[k]==e then entries[k]=nil end
            return true,"RELEASED"
        end
        return false,row and row.status=="DIRTY" and "DIRTY" or "UNKNOWN"
    end
    function service.ResolveActivation(session,char)
        local c=context(session);local e=type(session)=="string"and type(char)=="string"and entries[key(session,char)]
        if not c or not e or e.blocked or not runtime or not current(e.context)then return nil,"UNKNOWN"end
        -- Read-only recovery: a negative read never means the activation did not happen.
        local row=query(INSPECT,c.engineAccountId,char)
        if not row or row.lease_state~="HELD"or row.session_id~=session or row.holder_id~=c.holderId or row.generation~=c.generation or
            not uuid(row.authorization_id)or not id(row.account_id)or not number(row.fence)or row.character_id~=char then return nil,"UNKNOWN"end
        local candidate={accountId=row.account_id,characterId=char,sessionId=session,holderId=c.holderId,generation=c.generation,fence=row.fence,authorizationId=row.authorization_id}
        if not validate(c,candidate,true)then return nil,"UNKNOWN"end
        e.accountId,e.activationId,e.fence,e.status=row.account_id,row.authorization_id,row.fence,"ACTIVE"
        return grant(e)
    end
    function service.ValidateActivation(c,g)return validate(c,g,false)end
    validate=function(c,g,resolving)
        if not runtime or not plain(c)or not plain(g)or not current(c)or not number(g.characterId)or not number(g.fence)or not uuid(g.authorizationId)then return false end
        if g.sessionId~=c.sessionId or g.holderId~=c.holderId or(g.generation~=nil and g.generation~=c.generation)then return false end
        local e=entries[key(c.sessionId,g.characterId)]
        -- Locally initiated/known activation only. An inspect row cannot bootstrap authority.
        if not e or e.blocked or (e.status~="ACTIVE"and not resolving)or not current(e.context)then return false end
        if e.accountId and(e.accountId~=g.accountId or e.activationId~=g.authorizationId or e.fence~=g.fence)then return false end
        local row=query(VALID,runtime,proof,c.engineAccountId,g.characterId,c.sessionId,c.holderId,c.generation,g.fence,g.authorizationId)
        return entries[key(c.sessionId,g.characterId)]==e and not e.blocked and current(c)and row~=nil and row.status=="VALID"
    end
    function service.Revoke(session)
        if not alive or not runtime or not sessions[session]then return false,"UNKNOWN"end
        revoked[session]=true -- Immediate local denial, even if DB is unavailable.
        preparedCreates[session]=nil
        local row=query(REVOKE,runtime,proof,session)
        return row and row.status=="REVOKED"or false,row and row.status or"UNKNOWN"
    end
    function service.CreatePersistenceConnection(session,char)
        if not number(char)then return nil end
        local c=context(session);local e=c and entries[key(session,char)]
        if not e or e.status~="ACTIVE"or not service.ValidateActivation(c,grant(e))then return nil end
        local active=true;local proxy={}
        function proxy:SelectAsync(sql,done,...)
            if type(done)~="function"then error("INVALID_CALLBACK")end
            local p=table.pack(...)
            if not active or(sql~=OLD_PREPARE and sql~=OLD_APPLY)or not service.ValidateActivation(c,grant(e))then done({{status="REJECTED"}});return end
            if p[2]~=char or p[3]~=e.accountId or p[4]~=c.holderId or p[5]~=e.fence or not id(p[1])or not number(p[6])or type(p[7])~="string"or
                (sql==OLD_PREPARE and(p.n~=9 or p[8]~=c.generation or p[9]~=e.activationId))or(sql==OLD_APPLY and p.n~=7)then done({{status="REJECTED"}});return end
            local h=handle();if not h then done(nil,"DATABASE_UNAVAILABLE");return end
            local args={runtime,proof,c.engineAccountId,p[1],char,e.accountId,c.holderId,e.fence,p[6],p[7],c.generation,e.activationId}
            h:SelectAsync(sql==OLD_PREPARE and PREPARE or APPLY,function(rows,err)
                -- Suppressing a callback is not SQL cancellation; durable pending survives.
                if active and not e.blocked and entries[key(session,char)]==e and current(c)then done(rows,err)end
            end,table.unpack(args))
        end
        function proxy:Close()active=false end
        return proxy
    end
    function service.Close()
        if not alive then return false,"ALREADY_CLOSED"end
        alive=false -- Invalidate local work before the revocation query can reenter.
        local row=runtime and query(CLOSE,runtime,proof)or nil
        runtime,proof=nil,nil
        if db then pcall(function()db:Close()end);db=nil end
        -- Release the liveness lock only after close_v1 had its chance to end the runtime.
        if liveness then pcall(function()liveness:Close()end);liveness=nil end
        return row and row.status=="CLOSED"or false,row and row.status or"UNKNOWN"
    end
    return service
end
return Writer
