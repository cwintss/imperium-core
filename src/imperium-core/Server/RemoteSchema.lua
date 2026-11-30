-- SPDX-License-Identifier: MPL-2.0
-- Compile trusted, fixed route schemas once. Validate/copy each untrusted payload.
local Schema = {}
local maxFields, maxDepth, maxString = 16, 4, 256
local boundedKinds = {string=true, boolean=true, number=true, integer=true,
    enum=true, uuid=true, characterId=true, entity=true, object=true}

function Schema.Finite(value)
    return type(value)=="number" and value==value and value~=math.huge and value~=-math.huge
end

function Schema.Plain(value)
    return type(value)=="table" and getmetatable(value)==nil
end

-- A policy or entity check must finish on the same turn as the check it guards.
function Schema.AllowsNow(check,...)
    local thread=coroutine.create(check)
    local ok,allowed=coroutine.resume(thread,...)
    if coroutine.status(thread)~="dead" then
        coroutine.close(thread)
        return false
    end
    return ok and allowed==true
end

local function compile(node, depth, budget)
    assert(depth<=maxDepth and Schema.Plain(node) and boundedKinds[node.kind], "invalid remote schema")
    assert(node.optional==nil or type(node.optional)=="boolean", "invalid optional flag")
    local kind=node.kind
    local result={kind=kind,optional=node.optional==true}
    if kind=="object" then
        assert(Schema.Plain(node.fields), "object requires fields")
        local fields,count={},0
        for name,child in pairs(node.fields) do
            count=count+1
            budget.left=budget.left-1
            assert(count<=maxFields and budget.left>=0 and type(name)=="string"
                and #name<=48 and name:match("^[%a_][%w_]*$"), "invalid object field")
            fields[name]=compile(child,depth+1,budget)
        end
        result.fields=fields
    elseif kind=="string" then
        local minimum,maximum=math.tointeger(node.min or 1),math.tointeger(node.max)
        assert(minimum and maximum and minimum>=0 and minimum<=maximum and maximum<=maxString, "invalid string bounds")
        result.min,result.max=minimum,maximum
    elseif kind=="number" or kind=="integer" then
        assert(Schema.Finite(node.min) and Schema.Finite(node.max) and node.min<=node.max, "invalid number bounds")
        result.min,result.max=node.min,node.max
    elseif kind=="enum" then
        assert(Schema.Plain(node.values), "enum requires allowed values")
        local count,allowed=0,{}
        for _,item in pairs(node.values) do
            count=count+1
            assert(count<=maxFields and type(item)=="string" and #item<=maxString, "invalid enum values")
            allowed[item]=true
        end
        assert(count>0, "empty enum")
        result.values=allowed
    elseif kind=="entity" then
        assert(type(node.validate)=="function", "entity requires a server validator")
        result.validate=node.validate
    end
    return result
end

function Schema.Compile(fields, version)
    assert(type(version)=="number" and math.tointeger(version) and version>0, "invalid schema version")
    assert(Schema.Plain(fields) and fields.version==nil, "version is reserved")
    local root=compile({kind="object",fields=fields},1,{left=48})
    root.version=version
    return root
end

local function uuid(value)
    return type(value)=="string" and #value==36
        and value:match("^%x%x%x%x%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%x%x%x%x%x%x%x%x$")~=nil
end

local function characterId(value)
    return type(value)=="string" and #value<=19 and value:match("^[1-9]%d*$")~=nil
        and (#value<19 or value<="9223372036854775807")
end

local function check(schema, value)
    local kind=schema.kind
    if kind=="object" then
        if not Schema.Plain(value) then return nil,"INVALID_FIELD" end
        local version=schema.version
        if version and rawget(value,"version")~=version then return nil,"SCHEMA_VERSION" end
        local result={}
        if version then result.version=version end
        for name,item in next,value do
            if not (version and name=="version") then
                local field=schema.fields[name]
                if not field then return nil,"UNKNOWN_FIELD" end
                local checked,code=check(field,item)
                if code then return nil,code end
                result[name]=checked
            end
        end
        for name,field in pairs(schema.fields) do
            if not field.optional and result[name]==nil then return nil,"MISSING_FIELD" end
        end
        return result
    elseif kind=="entity" then
        if not Schema.AllowsNow(schema.validate,value) then return nil,"INVALID_ENTITY" end
        return value
    end

    local valid=false
    if kind=="string" then
        valid=type(value)=="string" and #value>=schema.min and #value<=schema.max
    elseif kind=="boolean" then
        valid=type(value)=="boolean"
    elseif kind=="number" or kind=="integer" then
        valid=Schema.Finite(value) and value>=schema.min and value<=schema.max
            and (kind=="number" or math.tointeger(value)~=nil)
    elseif kind=="enum" then
        valid=type(value)=="string" and #value<=maxString and schema.values[value]==true
    elseif kind=="uuid" then
        valid=uuid(value)
    elseif kind=="characterId" then
        valid=characterId(value)
    end
    if not valid then return nil,"INVALID_FIELD" end
    return value
end

Schema.Check=check
return Schema
