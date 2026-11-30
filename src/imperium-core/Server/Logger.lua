-- SPDX-License-Identifier: MPL-2.0
-- Flat structured fields only. Messages are trusted, non-secret text.
local Logger = {}
local routes = { Info = "Log", Debug = "Debug", Warn = "Warn", Error = "Error" }
local sensitive = { "password", "passwd", "pwd", "token", "secret", "credential",
    "apikey", "authorization", "cookie", "privatekey", "accesskey",
    "pass", "auth", "dsn", "webhook", "bearer", "jwt", "session", "connectionstring", "private" }

local function sensitive_key(key)
    local normalized = key:lower():gsub("[^a-z0-9]", "")
    for _, word in ipairs(sensitive) do
        if normalized:find(word, 1, true) then return true end
    end
    return false
end

local function clean(text)
    return (text:gsub("%c", function(c) return string.format("\\x%02X", c:byte()) end))
end

local function fields_text(fields)
    if fields == nil then return "" end
    if type(fields) ~= "table" or getmetatable(fields) ~= nil then
        return nil, "invalid_fields"
    end
    local keys = {}
    for key in next, fields do
        if type(key) ~= "string" or #key == 0 or #key > 64
            or not key:match("^[%w_.%-]+$") then
            return nil, "invalid_field_key"
        end
        keys[#keys + 1] = key
        if #keys > 16 then return nil, "too_many_fields" end
    end
    table.sort(keys)
    local parts = {}
    for _, key in ipairs(keys) do
        local value = rawget(fields, key)
        local kind = type(value)
        if sensitive_key(key) then
            value = "[REDACTED]"
        elseif kind == "string" then
            if #value > 256 then return nil, "field_too_long" end
            value = string.format("%q", clean(value))
        elseif kind == "number" then
            value = value == value and value ~= math.huge and value ~= -math.huge
                and tostring(value) or "[NONFINITE]"
        elseif kind == "boolean" then
            value = tostring(value)
        else
            value = "[OMITTED]"
        end
        parts[#parts + 1] = key .. "=" .. value
    end
    return #parts > 0 and (" | " .. table.concat(parts, " ")) or ""
end

function Logger.new(console, component, minimum)
    if type(console) ~= "table" then return nil, "invalid_console" end
    if type(component) ~= "string" or #component == 0 or #component > 64
        or not component:match("^[%w_.%-]+$") then
        return nil, "invalid_component"
    end
    for _, method in pairs(routes) do
        if type(console[method]) ~= "function" then return nil, "missing_console_method" end
    end
    minimum = minimum or "DEBUG"
    local ranks = { DEBUG=1, INFO=2, WARN=3, ERROR=4 }
    if not ranks[minimum] then return nil, "invalid_log_level" end
    local log = {}
    for name, method in pairs(routes) do
        local sink, level = console[method], name:upper()
        log[name] = function(message, fields)
            if type(message) ~= "string" or #message > 512 then
                return false, "invalid_message"
            end
            local suffix, err = fields_text(fields)
            if suffix == nil then return false, err end
            if ranks[level] < ranks[minimum] then return true, "filtered" end
            local line = "[IMPERIUM][" .. level .. "][" .. component .. "] "
                .. clean(message) .. suffix
            -- Never use user text as the Console format string.
            local ok = pcall(sink, "%s", line)
            if not ok then return false, "console_write_failed" end
            return true
        end
    end
    return log
end

return Logger
