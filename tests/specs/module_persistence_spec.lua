-- SPDX-License-Identifier: MPL-2.0
local dir = arg[0]:match("^(.*[/\\])") or "./"
local root = dir.."../src/imperium-core/Server/"
local env = setmetatable({Package={}}, {__index=_ENV})
env.Package.Require = function(name) return assert(loadfile(root..name,"t",env))() end
local Host = env.Package.Require("ModuleHost.lua")
local Data = env.Package.Require("CharacterModuleData.lua")
local Ops = env.Package.Require("CharacterOperations.lua")
local function definition()
    return assert(loadfile(dir.."module-persistence/Definition.lua"))()
end
local function fixture()
    local d = definition()
    local host = Host.new({[d.id]={definition=d,grants={},dataKey="required"}},
        {runtime={GetState=function()return "RUNNING" end}})
    assert(host.Start())
    return Data.Bind(host,d.id),host,d.id
end
local function payload(value)
    return {schema=1,value=value,modules={required={version=1,value=value}}}
end

return function(runner)
    runner:test("module persistence validates and projects the M3 stored field",function()
        local data = fixture()
        local input = payload(42)
        local root = assert(data.Validate(input))
        assert(root.value==42 and root.schema==1 and root.modules==nil)
        input.modules.required.value=99
        local projected=assert(data.Project(root))
        assert(projected.modules.required.version==1 and projected.modules.required.value==42)
    end)
    runner:test("module persistence rejects spoofed and malformed data",function()
        local data = fixture()
        local cases={
            {module={version=2,value=7},code="SCHEMA_VERSION"},
            {module={version=1,value=8},code="MODULE_VALUE_MISMATCH"},
            {module={version=1,value="7"},code="INVALID_FIELD"},
            {module={version=1},code="MISSING_FIELD"},
            {module={version=1,value=7,owner="fake"},code="UNKNOWN_FIELD"},
            {code="MISSING_MODULE_DATA"}
        }
        for _,case in ipairs(cases)do
            local request=payload(7)
            request.modules.required=case.module
            local normalized,reason=data.Validate(request)
            assert(not normalized and reason==case.code)
        end
        local request=payload(7);request.accountId="fake"
        assert(select(2,data.Validate(request))=="INVALID_PAYLOAD")
    end)
    runner:test("module persistence distinguishes optional data from an unregistered storage field",function()
        local required,optional=definition(),definition()
        optional.id,optional.data.key,optional.data.required="optional_probe","optional",false
        local host=Host.new({[required.id]={definition=required,grants={},dataKey="required"},
            [optional.id]={definition=optional,grants={},dataKey="optional"}},
            {runtime={GetState=function()return "RUNNING"end}})
        assert(host.Start())
        local data=Data.Bind(host,required.id)
        local input=payload(5)
        assert(data.Validate(input))
        input.modules.optional={version=1,value=5}
        assert(host.Freeze(input.modules))
        assert(select(2,data.Validate(input))=="MIGRATION_REQUIRED")
    end)
    runner:test("module persistence rejects ownership collisions before activation",function()
        local a,b=definition(),definition();b.id="another_probe"
        local host=Host.new({[a.id]={definition=a,grants={},dataKey="required"},
            [b.id]={definition=b,grants={},dataKey="required"}},
            {runtime={GetState=function()return "RUNNING" end}})
        assert(not host.Start())
        local data=Data.Bind(host,a.id)
        assert(select(2,data.Validate(payload(1)))=="MODULE_UNAVAILABLE")
    end)
    runner:test("module persistence shares canonical save bytes and retires waiters",function()
        local data,host,id=fixture()
        local deps,journalDeps
        local bridge={new=function(_,d)
            deps=d
            return {Open=function()return {Submit=function()end}end}
        end}
        local journal={new=function(d)journalDeps=d;return {Prepare=function()end}end}
        assert(Ops.OpenSave(bridge,{},journal,{}, {},{getRuntimeState=function()return "RUNNING"end,
            isCurrent=function()return true end,moduleData=data},"session","1"))
        assert(deps.validatePayload(payload(42))=='{"schema":1,"value":42}')
        assert(journalDeps.isCurrent() and deps.getRuntimeState()=="RUNNING")
        assert(host.Stop(id))
        assert(not journalDeps.isCurrent() and not deps.getRuntimeState())
        local fresh=fixture()
        assert(fresh.IsCurrent() and not data.IsCurrent())
        assert(select(2,deps.validatePayload(payload(42)))=="MODULE_UNAVAILABLE")
    end)
end
