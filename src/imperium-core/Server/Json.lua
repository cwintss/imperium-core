-- SPDX-License-Identifier: MPL-2.0
-- Deterministic JSON for persisted character documents. Object keys are sorted on encode,
-- so the same document always yields the same text. Decoding is strict (RFC 8259 subset).
-- Lua cannot tell an empty array from an empty object: an empty table encodes as {}.
local Json = {}
local MAX_DEPTH = 32

local escapes = { ['"'] = '\\"', ['\\'] = '\\\\', ['\b'] = '\\b', ['\f'] = '\\f',
    ['\n'] = '\\n', ['\r'] = '\\r', ['\t'] = '\\t' }

local function encodeString(value)
    return '"' .. value:gsub('[%c"\\]', function(c)
        return escapes[c] or string.format("\\u%04x", c:byte())
    end) .. '"'
end

local function isArray(value)
    local count = 0
    for key in next, value do
        if math.type(key) ~= "integer" or key < 1 then return false end
        count = count + 1
    end
    if count == 0 then return false end
    for index = 1, count do if value[index] == nil then return false end end
    return true
end

local encodeValue
function encodeValue(value, depth, seen)
    local kind = type(value)
    if kind == "string" then
        if not utf8.len(value) then error("JSON_INVALID_UTF8", 0) end
        return encodeString(value)
    elseif kind == "number" then
        if value ~= value or value == math.huge or value == -math.huge then error("JSON_INVALID_NUMBER", 0) end
        if math.type(value) == "integer" then return tostring(value) end
        local integral = math.tointeger(value)
        if integral then return tostring(integral) end
        return string.format("%.17g", value)
    elseif kind == "boolean" then
        return value and "true" or "false"
    elseif kind == "table" then
        if getmetatable(value) ~= nil then error("JSON_UNSUPPORTED_TABLE", 0) end
        if depth > MAX_DEPTH then error("JSON_TOO_DEEP", 0) end
        if seen[value] then error("JSON_CYCLE", 0) end
        seen[value] = true
        local parts = {}
        if isArray(value) then
            for index = 1, #value do parts[index] = encodeValue(value[index], depth + 1, seen) end
            seen[value] = nil
            return "[" .. table.concat(parts, ",") .. "]"
        end
        local keys = {}
        for key in next, value do
            if type(key) ~= "string" then error("JSON_INVALID_KEY", 0) end
            keys[#keys + 1] = key
        end
        table.sort(keys)
        for index, key in ipairs(keys) do
            parts[index] = encodeString(key) .. ":" .. encodeValue(value[key], depth + 1, seen)
        end
        seen[value] = nil
        return "{" .. table.concat(parts, ",") .. "}"
    end
    error("JSON_UNSUPPORTED_TYPE", 0)
end

function Json.Encode(value)
    local ok, result = pcall(encodeValue, value, 1, {})
    if ok then return result end
    return nil, type(result) == "string" and result or "JSON_ENCODE_FAILED"
end

local function decoder(text)
    local position = 1
    local function fail(code) error(code or "JSON_INVALID", 0) end
    local function skip()
        position = text:find("[^ \t\r\n]", position) or (#text + 1)
    end
    local parseValue
    local function parseString()
        position = position + 1
        local parts = {}
        while true do
            local c = text:sub(position, position)
            if c == "" then fail() end
            if c == '"' then position = position + 1; break end
            if c == "\\" then
                local e = text:sub(position + 1, position + 1)
                local map = { ['"'] = '"', ['\\'] = '\\', ['/'] = '/', b = '\b', f = '\f', n = '\n', r = '\r', t = '\t' }
                if map[e] then
                    parts[#parts + 1] = map[e]; position = position + 2
                elseif e == "u" then
                    local hex = text:sub(position + 2, position + 5)
                    if not hex:match("^%x%x%x%x$") then fail() end
                    local code = tonumber(hex, 16)
                    position = position + 6
                    if code >= 0xD800 and code <= 0xDBFF then
                        local low = text:sub(position, position + 5)
                        if not low:match("^\\u%x%x%x%x$") then fail() end
                        local second = tonumber(low:sub(3), 16)
                        if second < 0xDC00 or second > 0xDFFF then fail() end
                        code = 0x10000 + ((code - 0xD800) << 10) + (second - 0xDC00)
                        position = position + 6
                    elseif code >= 0xDC00 and code <= 0xDFFF then
                        fail()
                    end
                    parts[#parts + 1] = utf8.char(code)
                else
                    fail()
                end
            else
                if c:byte() < 0x20 then fail() end
                local run = text:match('^[^"\\%c]+', position)
                parts[#parts + 1] = run
                position = position + #run
            end
        end
        local value = table.concat(parts)
        if not utf8.len(value) then fail("JSON_INVALID_UTF8") end
        return value
    end
    local function digits()
        if not text:sub(position, position):match("%d") then fail() end
        position = text:find("[^%d]", position) or (#text + 1)
    end
    -- number = [ "-" ] ( "0" / 1-9 *DIGIT ) [ "." 1*DIGIT ] [ ("e"/"E") ["+"/"-"] 1*DIGIT ]
    local function parseNumber()
        local start = position
        if text:sub(position, position) == "-" then position = position + 1 end
        local first = text:sub(position, position)
        if first == "0" then
            position = position + 1
        elseif first:match("[1-9]") then
            digits()
        else
            fail()
        end
        local fractional = false
        if text:sub(position, position) == "." then
            position = position + 1; digits(); fractional = true
        end
        local e = text:sub(position, position)
        if e == "e" or e == "E" then
            position = position + 1
            local sign = text:sub(position, position)
            if sign == "+" or sign == "-" then position = position + 1 end
            digits(); fractional = true
        end
        local literal = text:sub(start, position - 1)
        local value = tonumber(literal)
        if not value or value ~= value or value == math.huge or value == -math.huge then fail() end
        if not fractional and math.type(value) == "float" then fail("JSON_INTEGER_RANGE") end
        return value
    end
    function parseValue(depth)
        if depth > MAX_DEPTH then fail("JSON_TOO_DEEP") end
        skip()
        local c = text:sub(position, position)
        if c == "{" then
            position = position + 1
            local result = {}
            skip()
            if text:sub(position, position) == "}" then position = position + 1; return result end
            while true do
                skip()
                if text:sub(position, position) ~= '"' then fail() end
                local key = parseString()
                if result[key] ~= nil then fail("JSON_DUPLICATE_KEY") end
                skip()
                if text:sub(position, position) ~= ":" then fail() end
                position = position + 1
                result[key] = parseValue(depth + 1)
                skip()
                local sep = text:sub(position, position)
                position = position + 1
                if sep == "}" then return result end
                if sep ~= "," then fail() end
            end
        elseif c == "[" then
            position = position + 1
            local result = {}
            skip()
            if text:sub(position, position) == "]" then position = position + 1; return result end
            while true do
                result[#result + 1] = parseValue(depth + 1)
                skip()
                local sep = text:sub(position, position)
                position = position + 1
                if sep == "]" then return result end
                if sep ~= "," then fail() end
            end
        elseif c == '"' then
            return parseString()
        elseif text:sub(position, position + 3) == "true" then
            position = position + 4; return true
        elseif text:sub(position, position + 4) == "false" then
            position = position + 5; return false
        elseif text:sub(position, position + 3) == "null" then
            -- Documents never contain null: an absent field is absent.
            fail("JSON_NULL_UNSUPPORTED")
        elseif c:match("[-%d]") then
            return parseNumber()
        end
        fail()
    end
    return function()
        local value = parseValue(1)
        skip()
        if position <= #text then fail() end
        return value
    end
end

function Json.Decode(text)
    if type(text) ~= "string" or #text == 0 or #text > 262144 then return nil, "JSON_INVALID" end
    local ok, result = pcall(decoder(text))
    if ok then return result end
    return nil, type(result) == "string" and result or "JSON_INVALID"
end
return Json
