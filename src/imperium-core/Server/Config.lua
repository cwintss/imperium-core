-- SPDX-License-Identifier: MPL-2.0
local Config = {}
local function object(value, allowed)
    if type(value) ~= "table" or getmetatable(value) ~= nil then return false end
    for key in next, value do if not allowed[key] then return false end end
    return true
end
local function identifier(value)
    return type(value) == "string" and value:match("^[a-z_][a-z0-9_]*$") ~= nil and #value <= 63
end
-- JSON decoders may return integral floats; accept only exact integers in range.
local function integer(value, low, high)
    local exact = type(value) == "number" and math.tointeger(value)
    return exact ~= nil and exact ~= false and exact >= low and exact <= high
end
-- Schema 2 persistence: loopback only, no credentials (libpq passfile supplies them).
local function persistence(data)
    if not object(data, { enabled=true, host=true, port=true, database=true, roles=true, pool=true }) then
        return nil
    end
    if data.enabled == false then
        if next(data, nil) ~= "enabled" or next(data, "enabled") ~= nil then return nil end
        return { enabled=false }
    end
    if data.enabled ~= true then return nil end
    if data.host ~= "127.0.0.1" and data.host ~= "localhost" then return nil end
    if not integer(data.port, 1, 65535) or not identifier(data.database) then return nil end
    local roles = data.roles
    if not object(roles, { write=true, read=true, recon=true }) or not identifier(roles.write)
        or not identifier(roles.read) or not identifier(roles.recon) then return nil end
    local pool = data.pool
    if not object(pool, { write=true, read=true }) or not integer(pool.write, 1, 32)
        or not integer(pool.read, 1, 16) then return nil end
    return { enabled=true, host=data.host, port=math.tointeger(data.port), database=data.database,
        roles={ write=roles.write, read=roles.read, recon=roles.recon },
        pool={ write=math.tointeger(pool.write), read=math.tointeger(pool.read) } }
end
local function copy(value)
    if type(value) ~= "table" then return value end
    local result = {}
    for key, item in next, value do result[key] = copy(item) end
    return result
end
function Config.Validate(data)
    if not object(data, { schema_version=true, runtime=true, logging=true, persistence=true }) then
        return nil, "CONFIG_FIELDS_INVALID"
    end
    local schema = type(data.schema_version) == "number" and math.tointeger(data.schema_version) or nil
    if schema ~= 1 and schema ~= 2 then return nil, "CONFIG_SCHEMA_INVALID" end
    if schema == 1 and data.persistence ~= nil then return nil, "CONFIG_FIELDS_INVALID" end
    local profiles = schema == 1 and { bootstrap=true } or { bootstrap=true, production=true }
    if not object(data.runtime, { profile=true }) or not profiles[data.runtime.profile] then
        return nil, "CONFIG_PROFILE_INVALID"
    end
    local levels = { DEBUG=true, INFO=true, WARN=true, ERROR=true }
    if not object(data.logging, { level=true }) or type(data.logging.level) ~= "string"
        or not levels[data.logging.level] then return nil, "CONFIG_LOGGING_INVALID" end
    local stored = { enabled=false }
    if schema == 2 then
        stored = persistence(data.persistence)
        if not stored then return nil, "CONFIG_PERSISTENCE_INVALID" end
    end
    -- Copy only validated scalars; never retain the caller's table.
    local level, profile = data.logging.level, data.runtime.profile
    return { GetSnapshot = function()
        local snapshot = { schema_version=schema, runtime={profile=profile}, logging={level=level} }
        if schema == 2 then snapshot.persistence = copy(stored) end
        return snapshot
    end }
end
function Config.Load(files, path)
    local exists_ok, exists = pcall(files.exists, path)
    if not exists_ok then return nil, "CONFIG_READ_FAILED" end
    if not exists then return nil, "CONFIG_MISSING" end
    local opened, file = pcall(files.open, path)
    if not opened or file == nil then return nil, "CONFIG_READ_FAILED" end
    local ok, data = pcall(function() return file:ReadJSON() end)
    local status_ok, failed = pcall(function() return file:HasFailed() end)
    local closed = pcall(function() file:Close() end)
    if not ok or data == nil then return nil, "CONFIG_JSON_INVALID" end
    if not status_ok or failed or not closed then return nil, "CONFIG_READ_FAILED" end
    return Config.Validate(data)
end
return Config
