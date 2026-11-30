-- SPDX-License-Identifier: MPL-2.0
local dir=arg[0]:match("^(.*[/\\])") or "./"
local Writer=assert(loadfile(dir.."../src/imperium-core/Server/AccountWriter.lua"))()
local session="s"
local function fixture(enabled)
    local state={generation="generation",calls=0}
    local db={}
    function db:Select(sql,...)
        if sql:find("open_v1",1,true) then return {{runtime_id="60185402-39d7-4a8a-a5f8-6010cf3ad6eb",
            runtime_proof="707d57f8-e5f5-4ce2-9390-7fd3014b09d9"}} end
        if sql:find("map_v1",1,true) then return {{status="MAPPED",account_id="server-account"}} end
        assert(sql:find("preflight_v1",1,true))
        local args={...}
        assert(args[3]=="verified-subject" and args[4]==session and args[5]=="1")
        state.calls=state.calls+1
        if state.changeOnQuery then state.generation="new-generation" end
        if state.down then error("driver unavailable") end
        return {state.row}
    end
    db.Close=function()end
    local writer=Writer.new({connect=function()return db end,enablePreflight=enabled,
        resolveIdentity=function(id)
            if id~=session then return nil end
            return {engineAccountId="verified-subject",sessionId=session,holderId="holder",generation=state.generation}
        end})
    assert(writer.Start() and writer.MapAccount(session))
    state.writer=writer
    return state
end

local function ready()
    return {status="READY",reason="V2_VERIFIED",character_version="3",fence="7",ownership_version="1",
        probe_state="V2",snapshot_state="V2",newer_issue="NONE",restore_fit="FORMAT_COMPATIBLE",
        payload="sensitive fixture",account_id="secret fixture"}
end

return function(runner)
    runner:test("preflight requires explicit trusted composition and identity",function()
        assert(fixture(false).writer.PreflightCharacter==nil)
        local h=fixture(true)
        assert(h.writer.PreflightCharacter("unknown","1").code=="NOT_OBSERVED")
        for _,id in ipairs({"0","2147483648","01","-1"}) do
            assert(h.writer.PreflightCharacter(session,id).code=="NOT_OBSERVED")
        end
        assert(h.calls==0)
    end)
    runner:test("preflight returns an observation without forwarding payload",function()
        local h=fixture(true)
        h.row=ready()
        local result=h.writer.PreflightCharacter(session,"1")
        assert(result.status=="READY" and result.code=="V2_VERIFIED")
        assert(result.observation.version=="3" and result.observation.fence=="7")
        assert(result.payload==nil and result.accountId==nil)
    end)
    runner:test("preflight fails closed on malformed response or connection loss",function()
        local h=fixture(true)
        h.row=ready();h.row.fence=nil
        assert(h.writer.PreflightCharacter(session,"1").code=="RESULT_UNAVAILABLE")
        h.row=ready();h.down=true
        local result=h.writer.PreflightCharacter(session,"1")
        assert(result.status=="UNKNOWN" and result.code=="RESULT_UNAVAILABLE" and result.observation==nil)
    end)
    runner:test("preflight discards evidence if generation changes across query",function()
        local h=fixture(true)
        h.row=ready();h.changeOnQuery=true
        local result=h.writer.PreflightCharacter(session,"1")
        assert(result.status=="UNKNOWN" and result.observation==nil and h.calls==1)
        assert(h.writer.PreflightCharacter(session,"1").code=="NOT_OBSERVED")
    end)
end
