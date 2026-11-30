-- SPDX-License-Identifier: MPL-2.0
-- Internal server composition. A save handle is bound to one active Session and character.
local Operations = {}

local function encode(payload)
    if type(payload) ~= "table" or getmetatable(payload) ~= nil then return nil end
    for key in pairs(payload) do
        if key ~= "schema" and key ~= "value" then return nil end
    end
    local value = math.tointeger(payload.value)
    if payload.schema ~= 1 or type(payload.value) ~= "number" or not value or value < 0 or value > 999999 then
        return nil
    end
    return string.format('{"schema":1,"value":%d}', value)
end

function Operations.OpenSave(Bridge, Adapter, Journal, writer, ownership, lifecycle, session, character)
    local moduleData = lifecycle.moduleData
    local function current()
        return lifecycle.isCurrent() and (not moduleData or moduleData.IsCurrent())
    end
    local function state()
        if moduleData and not moduleData.IsCurrent() then return nil end
        return lifecycle.getRuntimeState()
    end
    local document = lifecycle.document
    local function validate(payload)
        if document then
            -- Production document path: {schema=2, value=N, document={core, modules}} only.
            if type(payload) ~= "table" or getmetatable(payload) ~= nil or payload.schema ~= 2 then return nil, "INVALID_PAYLOAD" end
            for key in pairs(payload) do
                if key ~= "schema" and key ~= "value" and key ~= "document" then return nil, "INVALID_PAYLOAD" end
            end
            return document.Encode(payload.value, payload.document)
        end
        if not moduleData then return encode(payload) end
        if moduleData.Serialize then return moduleData.Serialize(payload) end
        local normalized, reason = moduleData.Validate(payload)
        if not normalized then return nil, reason end
        return encode(normalized)
    end
    local function connect()
        return assert(writer.CreatePersistenceConnection(session, character))
    end
    local function authorized(envelope)
        local grant = ownership.ResolveAuthorization(session, character)
        return grant ~= nil and grant.characterId == envelope.characterId and grant.accountId == envelope.accountId
            and grant.holderId == envelope.holderId and grant.fence == envelope.fence
            and grant.authorizationId == envelope.authorizationId
    end
    -- This lease can prepare writes, but only the separate recovery path reads
    -- their durable envelopes. There is no local ACK consumer on this lease.
    local journal = Journal.new({connect=connect, isCurrent=current, rememberPrepared=false,
        authorizeWrite=authorized, authorizeRead=function() return false end})
    local bridge = Bridge.new(Adapter, {connect=connect, prepare=journal.Prepare,
        resolveAuthorization=ownership.ResolveAuthorization, validatePayload=validate,
        schedule=lifecycle.schedule, cancel=lifecycle.cancel, getGeneration=lifecycle.getGeneration,
        getRuntimeState=state, getSession=lifecycle.getSession})
    local lease, err = bridge.Open(session, character)
    if not lease then bridge.Close(); journal.Close(); return nil, err end
    return {Save=lease.Submit, GetOperation=lease.GetOperation,
        Close=function() bridge.Close(); journal.Close() end}
end
return Operations
