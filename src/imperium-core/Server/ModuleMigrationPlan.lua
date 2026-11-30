-- SPDX-License-Identifier: MPL-2.0
-- Isolated maintenance composition only. A plan and its audit are never write authority.
local Plans = {}
local ttlMs,capacity = 300000,64
local namespace = "schema_probe"
local actionable = {CONVERTIBLE=true,INPUT_REQUIRED=true}

local function uuid(value)
    return type(value)=="string" and value:match(
        "^%x%x%x%x%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%x%x%x%x%x%x%x%x$") ~= nil
end
local function digits(value,limit)
    return type(value)=="string" and value:match("^[1-9]%d*$")
        and (#value<#limit or (#value==#limit and value<=limit))
end
local function digest(value)
    return type(value)=="string" and #value==64 and value:match("^[a-f0-9]+$")
end
local function points(value)
    return math.type(value)=="integer" and value>=0 and value<=9999
end
local function result(status,code)
    return {status=status,code=code}
end

function Plans.new(writer,operator,nowMs,allowAtomicApply)
    local records,alive,lastClock={},true,nil
    local service={}

    local function clock()
        local ok,value=pcall(nowMs)
        local now=ok and type(value)=="number" and math.tointeger(value)
        if not now or now<0 or (lastClock and now<lastClock) or now>math.maxinteger-ttlMs then
            alive=false
            records={}
            return nil
        end
        lastClock=now
        return now
    end

    local function view(plan)
        local preview = {operation="ATOMIC_SAVE_REQUIRED",applyAvailable=allowAtomicApply==true and plan.source==1,
            preserves={"character_root","history","snapshots"},missingFields={}}
        if plan.points==nil then preview.missingFields[1]="points"
        else preview.target={version=2,points=plan.points,bonus=plan.points*2} end
        preview.inputComplete=plan.points~=nil
        preview.conversion=plan.source==1 and "LOSSLESS_V1_TO_V2" or "EXPLICIT_INPUT"
        if plan.source==1 then preview.preserves[#preview.preserves+1]="points" end
        return {status=plan.state,planId=plan.id,characterId=plan.character,moduleId="m5_schema_probe",
            namespace=namespace,sourceSchema=plan.source==0 and "ABSENT" or plan.source,targetSchema=2,createdAtMs=plan.created,expiresAtMs=plan.expires,
            observation={version=plan.version,fence=plan.fence,ownershipVersion=plan.ownership},
            integrityRef=plan.integrity,preview=preview}
    end

    local function find(session,id)
        local plan=alive and records[id]
        if not plan or plan.session~=session then return nil,result("UNKNOWN","NOT_OBSERVED") end
        local now=clock()
        if not now then return nil,result("UNKNOWN","CLOCK_UNAVAILABLE") end
        if now>=plan.expires then
            records[plan.id]=nil
            return nil,result("STALE","EXPIRED")
        end
        if plan.busy then return nil,result("UNKNOWN","PLAN_BUSY") end
        return plan
    end

    local function verify(plan)
        local row=writer.ReviewModuleMigration(plan.session,plan.character)
        if not alive or records[plan.id]~=plan then return result("STALE","PLAN_RETIRED") end
        local now=clock()
        if not now or now>=plan.expires then
            records[plan.id]=nil
            return result("STALE","EXPIRED")
        end
        if not row or row.status=="UNKNOWN" then
            records[plan.id]=nil
            return result("UNKNOWN","OBSERVATION_UNAVAILABLE")
        end
        if row.status~=plan.sourceStatus or row.fingerprint~=plan.fingerprint or row.integrity_ref~=plan.integrity
            or row.character_version~=plan.version or row.fence~=plan.fence or row.ownership_version~=plan.ownership then
            records[plan.id]=nil
            return result("STALE","OBSERVATION_CHANGED")
        end
    end

    function service.Prepare(session,character)
        if not alive or not digits(character,"2147483647") then return result("UNKNOWN","NOT_OBSERVED") end
        local now=clock()
        if not now then return result("UNKNOWN","CLOCK_UNAVAILABLE") end
        local row=writer.ReviewModuleMigration(session,character)
        local observedAt=alive and clock()
        if not observedAt or observedAt>=now+ttlMs or not row then return result("UNKNOWN","OBSERVATION_UNAVAILABLE") end
        if row.status=="READY" then return result("READY","NO_CONVERSION_REQUIRED") end
        if row.status=="BLOCKED" then return result("BLOCKED","PREFLIGHT_BLOCKED") end
        if not actionable[row.status] then return result("UNKNOWN","OBSERVATION_UNAVAILABLE") end
        local source=row.status=="CONVERTIBLE" and 1 or 0
        local previous=tonumber(row.points)
        if not (uuid(row.plan_id) and digest(row.fingerprint) and digest(row.integrity_ref)
            and digits(row.expires_at,"9223372036854775807") and digits(row.character_version,"9223372036854775807")
            and digits(row.fence,"9223372036854775807") and digits(row.ownership_version,"9223372036854775807"))
            or (source==1 and (row.probe_state~="V1" or not points(previous)))
            or (source==0 and (row.probe_state~="ABSENT" or row.points~=nil)) then
            return result("UNKNOWN","OBSERVATION_UNAVAILABLE")
        end
        local count=0
        for id,plan in pairs(records) do
            if plan.expires<=now then records[id]=nil else count=count+1 end
        end
        if count>=capacity or records[row.plan_id] then return result("UNKNOWN","PLAN_CAPACITY") end
        local plan={id=row.plan_id,session=session,character=character,state=source==1 and "READY_FOR_APPROVAL" or "INPUT_REQUIRED",
            source=source,sourceStatus=row.status,points=previous,fingerprint=row.fingerprint,integrity=row.integrity_ref,
            version=row.character_version,fence=row.fence,ownership=row.ownership_version,
            created=now,expires=now+ttlMs,dbExpiry=row.expires_at}
        records[plan.id]=plan
        return view(plan)
    end

    function service.SupplyInput(session,id,input)
        local plan,denial=find(session,id)
        if not plan then return denial end
        if type(input)~="table" or getmetatable(input)~=nil or not points(input.points) then
            return result("REJECTED","INVALID_INPUT")
        end
        for key in pairs(input) do if key~="points" then return result("REJECTED","INVALID_INPUT") end end
        if plan.source~=0 then return result("REJECTED","VERIFIED_VALUE_IMMUTABLE") end
        if plan.state=="APPROVED" then
            records[id]=nil
            return result("STALE","APPROVAL_INVALIDATED")
        end
        plan.busy=true
        denial=verify(plan)
        plan.busy=false
        if denial then return denial end
        plan.points=input.points
        plan.state="READY_FOR_APPROVAL"
        return view(plan)
    end

    function service.Approve(session,operatorSession,id)
        local plan,denial=find(session,id)
        if not plan then return denial end
        if plan.state=="INPUT_REQUIRED" then return result("REJECTED","INPUT_REQUIRED") end
        if plan.approver and plan.approver~=operatorSession then return result("REJECTED","APPROVER_MISMATCH") end
        plan.busy=true
        denial=verify(plan)
        if denial then return denial end
        local ok,reason=writer.AuditModuleMigrationApproval(session,function(rt,proof,subject,ownerSession)
            return operator.ApproveModuleMigration(operatorSession,id,plan.character,plan.fingerprint,plan.points,
                plan.dbExpiry,rt,proof,subject,ownerSession)
        end)
        if not alive or records[id]~=plan then return result("STALE","PLAN_RETIRED") end
        if not ok then
            plan.busy=false
            if reason=="STALE" or plan.approver then
                records[id]=nil
                return result("STALE","APPROVAL_RETIRED")
            end
            if reason=="REJECTED" then return result("REJECTED","APPROVER_DENIED") end
            records[id]=nil
            return result("UNKNOWN","APPROVAL_UNCONFIRMED")
        end
        denial=verify(plan)
        plan.busy=false
        if denial then return denial end
        plan.approver=operatorSession
        plan.state="APPROVED"
        return view(plan)
    end

    function service.Preview(session,id)
        local plan,denial=find(session,id)
        if not plan then return denial end
        if plan.approver then return service.Approve(session,plan.approver,id) end
        plan.busy=true
        denial=verify(plan)
        plan.busy=false
        return denial or view(plan)
    end

    function service.Revoke(session,id)
        local plan=alive and records[id]
        if not plan or plan.session~=session then return result("UNKNOWN","NOT_OBSERVED") end
        records[id]=nil
        return result("STALE","REVOKED")
    end

    function service.Apply(session,id)
        local plan,denial=find(session,id)
        if not plan then return denial end
        if plan.state~="APPROVED" then return result("REJECTED","APPROVAL_REQUIRED") end
        if allowAtomicApply~=true or plan.source~=1 then
            local refreshed=service.Approve(session,plan.approver,id)
            if refreshed.status~="APPROVED" then return refreshed end
            return result("BLOCKED","ATOMIC_APPLY_UNAVAILABLE")
        end

        local epoch=writer.NextSelectionEpoch()
        if not epoch then return result("UNKNOWN","SELECTION_UNAVAILABLE") end
        plan.busy=true
        local reserved,reason=writer.AuditModuleMigrationApproval(session,function(rt,proof,subject,owner,holder,gen)
            return operator.ReserveModuleMigration(plan.approver,id,plan.character,plan.fingerprint,plan.points,
                plan.dbExpiry,rt,proof,subject,owner,holder,gen,epoch)
        end)
        local operation=reserved and reserved.status=="DURABLE" and reserved.operation_id
        if not alive or records[id]~=plan then
            return {status="UNKNOWN",code="PLAN_RETIRED",operationId=uuid(operation) and operation or nil}
        end
        -- Consume the Lua plan once dispatch is attempted. The committed journal
        -- is the recovery authority even if either SQL reply is lost.
        records[id]=nil
        if not uuid(operation) then
            local denial=reserved and reserved.status or reason
            if denial=="REJECTED" or denial=="STALE" then return result(denial,"RESERVATION_DENIED") end
            return {status="UNKNOWN",code="RESERVATION_UNCONFIRMED",planId=id}
        end

        local applied=writer.AuditModuleMigrationApproval(session,function(rt,proof,subject,owner,holder,gen)
            return operator.ApplyModuleMigration(plan.approver,id,operation,rt,proof,subject,owner,holder,gen,epoch)
        end)
        if alive and applied and applied.status=="COMMITTED" then
            return {status="COMMITTED",code="RECEIPT_RECORDED",operationId=operation}
        end
        return {status="UNKNOWN",code="RECOVERY_REQUIRED",operationId=operation}
    end

    function service.Close()
        alive=false
        records={}
    end
    return service
end

return Plans
