-- SPDX-License-Identifier: MPL-2.0
-- Trusted composition adapter for the existing M3 required module.
local Data = {}

function Data.Bind(host, moduleId, independent)
    local service = {Independent=independent == true}

    function service.IsCurrent()
        return host.IsReady(moduleId)
    end

    function service.Validate(payload)
        if not service.IsCurrent() then return nil, "MODULE_UNAVAILABLE" end
        if type(payload) ~= "table" or getmetatable(payload) ~= nil
            or payload.schema ~= 1 or type(payload.value) ~= "number" then
            return nil, "INVALID_PAYLOAD"
        end
        for field in pairs(payload) do
            if field ~= "schema" and field ~= "value" and field ~= "modules" then
                return nil, "INVALID_PAYLOAD"
            end
        end
        local value = math.tointeger(payload.value)
        if not value or value < 0 or value > 999999 then return nil, "INVALID_PAYLOAD" end

        local frozen, reason = host.Freeze(payload.modules)
        if not frozen then return nil, reason end
        if independent then
            local probe = frozen.schema_probe
            if not probe then return nil, "MISSING_MODULE_DATA" end
            for key in pairs(frozen) do
                if key ~= "schema_probe" then return nil, "MIGRATION_REQUIRED" end
            end
            if probe.version ~= 2 then return nil, "SCHEMA_VERSION" end
            if probe.bonus ~= probe.points * 2 then return nil, "MODULE_VALUE_MISMATCH" end
            return {schema=1,value=value,modules={schema_probe=probe}}
        end
        local required = frozen.required
        if not required then return nil, "MISSING_MODULE_DATA" end
        if required.version ~= 1 then return nil, "SCHEMA_VERSION" end
        if required.value ~= value then return nil, "MODULE_VALUE_MISMATCH" end
        for key in pairs(frozen) do
            if key ~= "required" then return nil, "MIGRATION_REQUIRED" end
        end
        -- M3's canonical JSON carries a single integer. SQL writes that integer to
        -- both rows and requires them to match before returning an owned load.
        return {schema=1, value=value}
    end

    if independent then
        function service.Serialize(payload)
            local normalized, reason = service.Validate(payload)
            if not normalized then return nil, reason end
            local probe = normalized.modules.schema_probe
            return string.format('{"schema":1,"value":%d,"modules":{"schema_probe":{"version":2,"points":%d,"bonus":%d}}}',
                normalized.value,probe.points,probe.bonus)
        end
    end

    function service.Project(payload, row)
        if independent then
            if not service.IsCurrent() then return nil, "MODULE_UNAVAILABLE" end
            if row.probe_version == nil and row.probe_points == nil and row.probe_bonus == nil then
                return {schema=payload.schema,value=payload.value,modules={}}
            end
            local points, bonus = tonumber(row.probe_points), tonumber(row.probe_bonus)
            if row.probe_version == "1" and points and row.probe_bonus == nil then
                bonus = points * 2 -- In-memory projection. Only an authorized write upgrades storage.
            elseif row.probe_version ~= "2" then
                return nil, "SCHEMA_VERSION"
            end
            return service.Validate({schema=payload.schema,value=payload.value,
                modules={schema_probe={version=2,points=points,bonus=bonus}}})
        end
        local projected = {schema=payload.schema, value=payload.value,
            modules={required={version=1,value=payload.value}}}
        local _, reason = service.Validate(projected)
        if reason then return nil, reason end
        return projected
    end

    return service
end

return Data
