-- SPDX-License-Identifier: MPL-2.0
local dir=arg[0]:match("^(.*[/\\])") or "./"
local Plans=assert(loadfile(dir.."../src/imperium-core/Server/ModuleMigrationPlan.lua"))()
local function fixture(status,allowApply)
    local h={time=1000,sequence=0,audit=0,permission=true,owner=true,seen={}}
    h.row={status=status or "INPUT_REQUIRED",probe_state=status=="CONVERTIBLE" and "V1" or "ABSENT",
        points=status=="CONVERTIBLE" and "7" or nil,expires_at="1800000200",
        integrity_ref=string.rep("a",64),fingerprint=string.rep("b",64),
        character_version="3",fence="5",ownership_version="1"}
    local writer={
        NextSelectionEpoch=function()return "1"end,
        ReviewModuleMigration=function(session,id)
            if session~="owner" or id~="1" or not h.owner then return nil end
            h.sequence=h.sequence+1
            h.row.plan_id=string.format("22d833c4-3f1b-46bb-9a97-%012d",h.sequence)
            return h.row
        end,
        AuditModuleMigrationApproval=function(session,submit)
            return submit("fixture-runtime","fixture-proof","fixture-subject",session,"holder","generation")
        end
    }
    local operator={
        ApproveModuleMigration=function(session,id,character,fingerprint,points,expiry,rt,proof,subject,owner)
            assert(character=="1" and owner=="owner" and subject=="fixture-subject")
            if not h.permission or session~="operator" then return nil,"REJECTED" end
            if not h.seen[id] then h.seen[id]=points;h.audit=h.audit+1 end
            if h.onAudit then h.onAudit() end
            if h.lostReply then return nil,"UNKNOWN" end
            return true
        end
    }
    function operator.ReserveModuleMigration(session,id,character,fingerprint,points,expiry,rt,proof,subject,owner,holder,gen,epoch)
        assert(session=="operator" and h.seen[id]==7 and character=="1" and points==7)
        assert(owner=="owner" and holder=="holder" and gen=="generation" and epoch=="1")
        h.reservations=(h.reservations or 0)+1
        if h.onReserve then h.onReserve() end
        if h.reserveUnknown then return nil,"UNKNOWN" end
        return {status="DURABLE",operation_id="1244d333-3f1b-46bb-9a97-000000000001"}
    end
    function operator.ApplyModuleMigration(session,plan,operation,rt,proof,subject,owner,holder,gen,epoch)
        assert(h.reservations==1 and h.seen[plan]==7 and owner=="owner" and epoch=="1")
        h.dispatched=operation
        if h.onApply then h.onApply() end
        if h.applyUnknown then return nil,"UNKNOWN" end
        return {status="COMMITTED"}
    end
    h.service=Plans.new(writer,operator,function()return h.time end,allowApply)
    return h
end

return function(runner)
    runner:test("migration plan returns safe classifications without allocating a plan",function()
        for _,status in ipairs({"READY","BLOCKED","UNKNOWN"}) do
            local h=fixture(status)
            local result=h.service.Prepare("owner","1")
            assert(result.status==status and result.planId==nil and h.audit==0)
        end
    end)
    runner:test("migration plan requires strict explicit data and separate approval",function()
        local h=fixture()
        local s=h.service
        local plan=s.Prepare("owner","1")
        assert(plan.status=="INPUT_REQUIRED" and plan.preview.missingFields[1]=="points" and plan.preview.target==nil)
        assert(s.Approve("owner","operator",plan.planId).code=="INPUT_REQUIRED")
        for _,bad in ipairs({{}, {points="0"}, {points=-1}, {points=10000}, {points=0,owner="spoof"}}) do
            assert(s.SupplyInput("owner",plan.planId,bad).code=="INVALID_INPUT")
        end
        local ready=s.SupplyInput("owner",plan.planId,{points=0})
        assert(ready.status=="READY_FOR_APPROVAL" and ready.preview.target.points==0)
        ready.preview.target.points=9
        assert(s.Preview("owner",plan.planId).preview.target.points==0)
        assert(h.audit==0 and s.Apply("owner",plan.planId).code=="APPROVAL_REQUIRED")
    end)
    runner:test("migration plan protects verified V1 and keeps apply closed",function()
        local h=fixture("CONVERTIBLE")
        local s=h.service
        local plan=s.Prepare("owner","1")
        assert(plan.sourceSchema==1 and plan.preview.target.points==7 and plan.preview.target.bonus==14)
        assert(s.SupplyInput("owner",plan.planId,{points=8}).code=="VERIFIED_VALUE_IMMUTABLE")
        assert(s.Approve("foreign","operator",plan.planId).code=="NOT_OBSERVED")
        assert(s.Approve("owner","impostor",plan.planId).code=="APPROVER_DENIED")
        assert(s.Approve("owner","operator",plan.planId).status=="APPROVED")
        assert(s.Approve("owner","operator",plan.planId).status=="APPROVED" and h.audit==1)
        assert(s.Apply("owner",plan.planId).code=="ATOMIC_APPLY_UNAVAILABLE" and h.audit==1)
        h.permission=false
        assert(s.Preview("owner",plan.planId).status=="STALE")
    end)
    runner:test("migration plan invalidates on every recorded observation change",function()
        for _,field in ipairs({"character_version","fence","ownership_version","integrity_ref","fingerprint"}) do
            local h=fixture("CONVERTIBLE")
            local plan=h.service.Prepare("owner","1")
            h.row[field]="changed"
            assert(h.service.Approve("owner","operator",plan.planId).status=="STALE" and h.audit==0)
        end
    end)
    runner:test("migration plan rejects expiry, forged IDs and changed approved input",function()
        local h=fixture()
        local s=h.service
        assert(s.Preview("owner","not-a-plan").code=="NOT_OBSERVED")
        local id=s.Prepare("owner","1").planId
        h.time=h.time+300000
        assert(s.Preview("owner",id).code=="EXPIRED")
        id=s.Prepare("owner","1").planId
        assert(s.SupplyInput("owner",id,{points=7}).status=="READY_FOR_APPROVAL")
        assert(s.Approve("owner","operator",id).status=="APPROVED")
        assert(s.SupplyInput("owner",id,{points=8}).code=="APPROVAL_INVALIDATED")
        assert(s.Apply("owner",id).code=="NOT_OBSERVED")
    end)
    runner:test("migration plan fails closed on driver uncertainty, revoke and reload",function()
        local h=fixture("CONVERTIBLE")
        local s=h.service
        local id=s.Prepare("owner","1").planId
        h.lostReply=true
        assert(s.Approve("owner","operator",id).code=="APPROVAL_UNCONFIRMED" and h.audit==1)
        assert(s.Preview("owner",id).code=="NOT_OBSERVED")
        h.lostReply=false
        id=s.Prepare("owner","1").planId
        h.onAudit=function()s.Revoke("owner",id)end
        assert(s.Approve("owner","operator",id).code=="PLAN_RETIRED")
        id=s.Prepare("owner","1").planId
        h.onAudit=s.Close
        assert(s.Approve("owner","operator",id).code=="PLAN_RETIRED")
        assert(fixture("CONVERTIBLE").service.Apply("owner",id).code=="NOT_OBSERVED")
    end)
    runner:test("lab V1 migration requires approval and dispatches one durable reserved operation",function()
        local h=fixture("CONVERTIBLE",true)
        local s=h.service
        local plan=s.Prepare("owner","1")
        assert(plan.preview.applyAvailable and s.Apply("owner",plan.planId).code=="APPROVAL_REQUIRED")
        assert(s.Approve("owner","operator",plan.planId).status=="APPROVED")
        local a=s.Apply("owner",plan.planId)
        assert(a.status=="COMMITTED" and a.operationId==h.dispatched and h.reservations==1)
        assert(s.Apply("owner",plan.planId).code=="NOT_OBSERVED")
    end)
    runner:test("lost reservation or retired plan prevents dispatch",function()
        for _,lost in ipairs({true,false}) do
            local h=fixture("CONVERTIBLE",true)
            local s=h.service
            local plan=s.Prepare("owner","1")
            assert(s.Approve("owner","operator",plan.planId).status=="APPROVED")
            if lost then h.reserveUnknown=true else h.onReserve=s.Close end
            local a=s.Apply("owner",plan.planId)
            assert(a.status=="UNKNOWN" and h.reservations==1 and not h.dispatched)
        end
    end)
    runner:test("lost apply response or retired generation preserves operation for recovery",function()
        for _,lost in ipairs({true,false}) do
            local h=fixture("CONVERTIBLE",true)
            local s=h.service
            local plan=s.Prepare("owner","1")
            assert(s.Approve("owner","operator",plan.planId).status=="APPROVED")
            if lost then h.applyUnknown=true else h.onApply=s.Close end
            local a=s.Apply("owner",plan.planId)
            assert(a.status=="UNKNOWN" and a.operationId==h.dispatched)
        end
    end)
end
