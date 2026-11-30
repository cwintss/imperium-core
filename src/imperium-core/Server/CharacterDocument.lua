-- SPDX-License-Identifier: MPL-2.0
-- Versioned character document. Mirrors the SQL structure
-- check (private.valid_document) and adds per-module content validation. Sections of modules
-- that are not loaded are kept verbatim so that disabling a module never destroys its data.
local Document = {}
local MAX_BYTES = 65536
local MAX_MODULES = 32

local function plain(value) return type(value) == "table" and getmetatable(value) == nil end
local function moduleKey(key) return type(key) == "string" and key:match("^[a-z][a-z0-9_]*$") ~= nil and #key <= 32 end
local function version(value)
    local exact = type(value) == "number" and math.tointeger(value)
    return exact and exact >= 1 and exact <= 65535 and exact or nil
end
local function onlyKeys(value, allowed)
    for key in next, value do if not allowed[key] then return false end end
    return true
end
local function copy(value)
    if type(value) ~= "table" then return value end
    local result = {}
    for key, item in next, value do result[key] = copy(item) end
    return result
end

-- deps.json: Json module; deps.modules: { [id] = { version=int, validate=fn(data)->data|nil,reason,
--   migrate=fn(data, fromVersion)->data|nil,reason (optional) } }; deps.validateCore: optional fn(core)->core|nil,reason
function Document.new(deps)
    assert(plain(deps) and deps.json, "CharacterDocument requires json")
    local definitions = {}
    for id, definition in pairs(deps.modules or {}) do
        assert(moduleKey(id) and plain(definition) and version(definition.version)
            and type(definition.validate) == "function", "invalid module definition " .. tostring(id))
        definitions[id] = definition
    end
    local service = {}

    function service.Empty() return { core = {}, modules = {} } end

    -- Returns a normalized deep copy, or nil and a reason code.
    function service.Validate(document)
        if not plain(document) or not onlyKeys(document, { core = true, modules = true }) then return nil, "DOCUMENT_INVALID" end
        if not plain(document.core) or not plain(document.modules) then return nil, "DOCUMENT_INVALID" end
        local core = copy(document.core)
        if deps.validateCore then
            local ok, checked, reason = pcall(deps.validateCore, core)
            if not ok or not plain(checked) then return nil, ok and reason or "CORE_INVALID" end
            core = checked
        end
        local modules, count = {}, 0
        for id, section in next, document.modules do
            count = count + 1
            if count > MAX_MODULES or not moduleKey(id) or not plain(section)
                or not onlyKeys(section, { version = true, data = true }) then return nil, "DOCUMENT_INVALID" end
            local current = version(section.version)
            if not current or not plain(section.data) then return nil, "DOCUMENT_INVALID" end
            local definition = definitions[id]
            local data = copy(section.data)
            if definition then
                if current ~= definition.version then
                    if current > definition.version or type(definition.migrate) ~= "function" then
                        return nil, "MODULE_MIGRATION_REQUIRED"
                    end
                    local ok, migrated, reason = pcall(definition.migrate, data, current)
                    if not ok or not plain(migrated) then return nil, ok and reason or "MODULE_MIGRATION_FAILED" end
                    data, current = migrated, definition.version
                end
                local ok, checked, reason = pcall(definition.validate, data)
                if not ok or not plain(checked) then return nil, ok and (reason or "MODULE_INVALID") or "MODULE_INVALID" end
                data = checked
            end
            modules[id] = { version = current, data = data }
        end
        local normalized = { core = core, modules = modules }
        local text, reason = deps.json.Encode(normalized)
        if not text then return nil, reason end
        if #text > MAX_BYTES then return nil, "DOCUMENT_TOO_LARGE" end
        return normalized
    end

    -- value is the protocol scalar kept for compatibility (0..999999).
    function service.Encode(value, document)
        local scalar = type(value) == "number" and math.tointeger(value)
        if not scalar or scalar < 0 or scalar > 999999 then return nil, "INVALID_PAYLOAD" end
        local normalized, reason = service.Validate(document)
        if not normalized then return nil, reason end
        return deps.json.Encode({ schema = 2, value = scalar, document = normalized })
    end

    function service.Decode(text)
        if text == nil then return service.Empty() end
        local decoded, reason = deps.json.Decode(text)
        if not decoded then return nil, reason end
        return service.Validate(decoded)
    end

    -- A module may only read and replace its own section; other sections are untouched.
    function service.GetSection(document, id)
        local section = plain(document) and plain(document.modules) and document.modules[id]
        if section then return copy(section.data), section.version end
    end
    function service.WithSection(document, id, data)
        local definition = definitions[id]
        if not definition then return nil, "MODULE_UNKNOWN" end
        local next_document = copy(document)
        if not plain(next_document) or not plain(next_document.modules) then return nil, "DOCUMENT_INVALID" end
        next_document.modules[id] = { version = definition.version, data = copy(data) }
        return service.Validate(next_document)
    end
    return service
end
return Document
