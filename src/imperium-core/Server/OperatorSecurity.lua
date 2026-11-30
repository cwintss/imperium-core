-- SPDX-License-Identifier: MPL-2.0
-- Internal only. Compose with PlayerIdentity.ResolveTrustedBinding and separate
-- server-held binder/action connections. Never pass this service to clients.
local Security={}
local scope="CAST(:0 AS uuid), CAST(:1 AS uuid)"
local OPEN="SELECT * FROM imperium_operator.open_runtime_v1()"
local BIND="SELECT * FROM imperium_operator.bind_v1("..scope..", CAST(:2 AS text), CAST(:3 AS text), CAST(:4 AS text), CAST(:5 AS text))"
local CLOSE="SELECT imperium_operator.close_v1("..scope..", CAST(:2 AS text)) AS status"
local CLOSE_RUNTIME="SELECT imperium_operator.close_v1("..scope..", NULL::text) AS status"
local CURRENT="SELECT imperium_operator.current_v1(CAST(:0 AS uuid)) AS status"
local DIAGNOSE="SELECT * FROM imperium_operator.diagnose_v1(CAST(:0 AS uuid), CAST(:1 AS text), CAST(:2 AS uuid))"
local RESTORE_STATUS="SELECT * FROM imperium_operator.restore_status_v1("..scope..")"
local RESTORE="SELECT * FROM imperium_operator.restore_v1(CAST(:0 AS uuid), CAST(:1 AS uuid), CAST(:2 AS int), CAST(:3 AS uuid), CAST(:4 AS bigint))"

local function uuid(v)
    return type(v)=="string" and v:match("^%x%x%x%x%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%x%x%x%x%x%x%x%x$")
end
local function integer(v,n)
    return type(v)=="string" and #v<=#n and (#v<#n or v<=n) and v:match("^[1-9]%d*$")
end

function Security.new(resolveTrustedBinding,binder,actions)
    local alive,started=true,false
    local runtime,proof
    local sessions,retired={},{}
    local service={}

    local function query(handle,sql,...)
        local ok,rows,err=pcall(function(...) return handle:Select(sql,...) end,...)
        if not ok or err~=nil or type(rows)~="table" or #rows~=1 or type(rows[1])~="table" then return nil end
        return rows[1]
    end

    local function identity(session)
        if not alive or type(session)~="string" or #session==0 or #session>256 or retired[session] then return nil end
        local ok,result=pcall(resolveTrustedBinding,session)
        if not alive or retired[session] or not ok or type(result)~="table" or result.sessionId~=session
            or type(result.engineAccountId)~="string" or type(result.holderId)~="string"
            or type(result.generation)~="string" then return nil end
        return {subject=result.engineAccountId,holder=result.holderId,generation=result.generation}
    end

    local function current(session,slot)
        local binding=identity(session)
        return sessions[session]==slot and binding and slot.subject==binding.subject
            and slot.holder==binding.holder and slot.generation==binding.generation
    end

    function service.Start()
        if not alive or started then return false,"REJECTED" end
        started=true
        local row=query(binder,OPEN)
        if not alive or not row or not uuid(row.runtime_id) or not uuid(row.proof) then return false,"UNKNOWN" end
        runtime,proof=row.runtime_id,row.proof
        return true
    end

    function service.Bind(session)
        local binding=identity(session)
        if not runtime or not binding or sessions[session] then return false,"REJECTED" end
        sessions[session]=binding
        local row=query(binder,BIND,runtime,proof,binding.subject,session,binding.holder,binding.generation)
        if not current(session,binding) or not row then return false,"UNKNOWN" end
        if row.status~="BOUND" or not uuid(row.token) then return false,"REJECTED" end
        binding.token=row.token
        return true
    end

    local function perform(session,sql,...)
        local slot=sessions[session]
        if not slot or not slot.token or not current(session,slot) then return nil,"REJECTED" end
        local row=query(actions,sql,slot.token,...)
        if not row or not current(session,slot) then return nil,"UNKNOWN" end
        if row.status=="REJECTED" then return nil,"REJECTED" end
        -- A completed SQL action may have won the race. Withhold callbacks/results
        -- if the authorization has expired by the time the answer is delivered.
        local fresh=query(actions,CURRENT,slot.token)
        if not fresh or fresh.status~="CURRENT" or not current(session,slot) then return nil,"UNKNOWN" end
        return row
    end

    function service.Diagnose(session,kind,operation)
        if (kind~="CREATE" and kind~="SAVE") or not uuid(operation) then return nil,"INVALID_REQUEST" end
        local row,err=perform(session,DIAGNOSE,kind,operation)
        if not row then return nil,err end
        return {status=row.status,reason=row.reason,receiptStatus=row.receipt_status,
            terminalStatus=row.terminal_status,recommendation=row.recommendation}
    end

    function service.Restore(session,operation,character,snapshot,version)
        if not uuid(operation) or not uuid(snapshot) or not integer(character,"2147483647")
            or not integer(version,"9223372036854775807") then return nil,"INVALID_REQUEST" end
        local row,err=perform(session,RESTORE,operation,character,snapshot,version)
        if not row then return nil,err end
        return {status=row.status,version=row.result_version}
    end

    function service.ApproveModuleMigration(session,planId,character,fingerprint,points,expiry,rt,writerProof,subject,ownerSession)
        if not uuid(planId) or not integer(character,"2147483647") or type(fingerprint)~="string"
            or #fingerprint~=64 or not fingerprint:match("^[a-f0-9]+$")
            or math.type(points)~="integer" or points<0 or points>9999 or not integer(expiry,"9223372036854775807")
            or not uuid(rt) or not uuid(writerProof) or type(subject)~="string" or type(ownerSession)~="string" then
            return nil,"INVALID_REQUEST"
        end
        local sql = "SELECT imperium_operator.approve_module_migration_v1(CAST(:0 AS uuid),CAST(:1 AS uuid),"
            .. "CAST(:2 AS int),CAST(:3 AS text),CAST(:4 AS int),CAST(:5 AS bigint),CAST(:6 AS uuid),"
            .. "CAST(:7 AS uuid),CAST(:8 AS text),CAST(:9 AS text)) AS status"
        local row, err = perform(session,sql,planId,character,fingerprint,tostring(points),expiry,rt,writerProof,subject,ownerSession)
        if not row then return nil,err end
        if row.status~="APPROVED" then return nil,row.status=="STALE" and "STALE" or "UNKNOWN" end
        return true
    end

    -- Only the isolated maintenance composition calls these functions. SQL
    -- validates the current operator and the independently verified writer.
    function service.ReserveModuleMigration(session,plan,character,fingerprint,points,expiry,rt,proof,subject,owner,holder,gen,epoch)
        local sql = "SELECT * FROM imperium_operator.reserve_module_migration_v1(CAST(:0 AS uuid),CAST(:1 AS uuid),"
            .. "CAST(:2 AS int),CAST(:3 AS text),CAST(:4 AS int),CAST(:5 AS bigint),CAST(:6 AS uuid),CAST(:7 AS uuid),"
            .. "CAST(:8 AS text),CAST(:9 AS text),CAST(:10 AS text),CAST(:11 AS text),CAST(:12 AS bigint))"
        return perform(session,sql,plan,character,fingerprint,tostring(points),expiry,rt,proof,subject,owner,holder,gen,epoch)
    end

    function service.ApplyModuleMigration(session,plan,operation,rt,proof,subject,owner,holder,gen,epoch)
        local sql = "SELECT imperium_operator.apply_module_migration_v1(CAST(:0 AS uuid),CAST(:1 AS uuid),"
            .. "CAST(:2 AS uuid),CAST(:3 AS uuid),CAST(:4 AS uuid),CAST(:5 AS text),CAST(:6 AS text),"
            .. "CAST(:7 AS text),CAST(:8 AS text),CAST(:9 AS bigint)) AS status"
        return perform(session,sql,plan,operation,rt,proof,subject,owner,holder,gen,epoch)
    end

    function service.RestoreStatus(session,operation)
        if not uuid(operation) then return nil,"INVALID_REQUEST" end
        local row,err=perform(session,RESTORE_STATUS,operation)
        if not row then return nil,err end
        return {status=row.status,version=row.result_version}
    end

    function service.EndSession(session)
        if type(session)~="string" or #session==0 or #session>256 then return false,"REJECTED" end
        sessions[session],retired[session]=nil,true
        if not runtime then return false,"UNKNOWN" end
        local row=query(binder,CLOSE,runtime,proof,session)
        if row and row.status=="CLOSED" then return true,"CLOSED" end
        return false,"UNKNOWN"
    end

    function service.Close()
        if not alive then return false,"ALREADY_CLOSED" end
        alive=false
        sessions={}
        local row=runtime and query(binder,CLOSE_RUNTIME,runtime,proof)
        runtime,proof=nil,nil
        for _,handle in ipairs({binder,actions}) do pcall(function() handle:Close() end) end
        if row and row.status=="CLOSED" then return true,"CLOSED" end
        return false,"UNKNOWN"
    end
    return service
end

return Security
