-- SPDX-License-Identifier: MPL-2.0
local dir=arg[0]:match("^(.*[/\\])") or "./"
local root=dir.."../src/imperium-core/Server/"
local env=setmetatable({Package={}}, {__index=_ENV})
env.Package.Require=function(name)return assert(loadfile(root..name,"t",env))() end
local Data=env.Package.Require("CharacterModuleData.lua")
local Host=env.Package.Require("ModuleHost.lua")
local function fixture()
    local d=assert(loadfile(dir.."module-schema/Definition.lua"))()
    local host=Host.new({[d.id]={definition=d,grants={},dataKey="schema_probe"}},
        {runtime={GetState=function()return "RUNNING"end}})
    assert(host.Start())
    return Data.Bind(host,d.id,true),host
end

return function(runner)
    runner:test("module schema projects existing V1 with the deterministic V2 fields",function()
        local data=fixture()
        local rootPayload={schema=1,value=42}
        local v1=assert(data.Project(rootPayload,{probe_version="1",probe_points="7"}))
        local v2=assert(data.Project(rootPayload,{probe_version="2",probe_points="7",probe_bonus="14"}))
        local wire='{"schema":1,"value":42,"modules":{"schema_probe":{"version":2,"points":7,"bonus":14}}}'
        assert(data.Serialize(v1)==wire and data.Serialize(v2)==wire)
    end)
    runner:test("module schema distinguishes absent enrollment and rejects unknown data",function()
        local data=fixture()
        local rootPayload={schema=1,value=42}
        local legacy=assert(data.Project(rootPayload,{}))
        assert(next(legacy.modules)==nil)
        assert(select(2,data.Serialize(legacy))=="MISSING_MODULE_DATA")
        assert(select(2,data.Project(rootPayload,{probe_version="3",probe_points="7"}))=="SCHEMA_VERSION")
        assert(select(2,data.Project(rootPayload,{probe_version="2",probe_points="7",probe_bonus="15"}))=="MODULE_VALUE_MISMATCH")
    end)
    runner:test("module schema reload cannot reactivate retired serializer",function()
        local stale,host=fixture()
        local request=assert(stale.Project({schema=1,value=42},{probe_version="1",probe_points="7"}))
        assert(host.Close())
        local fresh=fixture()
        assert(fresh.Serialize(request))
        assert(select(2,stale.Serialize(request))=="MODULE_UNAVAILABLE")
    end)
end
