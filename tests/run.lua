-- SPDX-License-Identifier: MPL-2.0
local tests_dir = arg[0]:match("^(.*[/\\])") or "./"
package.path = tests_dir .. "?.lua;" .. package.path

local ok, result = xpcall(function()
    assert(_VERSION == "Lua 5.4", "Lua 5.4 is required")
    local suite = "specs.runner_spec"
    if arg[1] == "--fixture-failure" and arg[2] == nil then
        suite = "fixtures.failure_suite"
    elseif arg[1] == "--modules" and arg[2] == nil then
        suite = "specs.module_host_spec"
    elseif arg[1] == "--module-persistence" and arg[2] == nil then
        suite = "specs.module_persistence_spec"
    elseif arg[1] == "--module-schema" and arg[2] == nil then
        suite = "specs.module_schema_spec"
    elseif arg[1] == "--legacy-preflight" and arg[2] == nil then
        suite = "specs.legacy_preflight_spec"
    elseif arg[1] == "--migration-approval" and arg[2] == nil then
        suite = "specs.migration_approval_spec"
    elseif arg[1] ~= nil then
        error("usage: lua54 tests/run.lua [--fixture-failure|--modules|--module-persistence|--module-schema|--legacy-preflight|--migration-approval]")
    end
    local runner = require("runner").new()
    require(suite)(runner)
    if suite == "specs.runner_spec" then require("specs.logger_spec")(runner); require("specs.config_spec")(runner); require("specs.runtime_spec")(runner); require("specs.remediation_spec")(runner); require("specs.lifecycle_spec")(runner); require("specs.session_spec")(runner); require("specs.reconnect_spec")(runner); require("specs.d5_spec")(runner); require("specs.cleanup_spec")(runner); require("specs.ownership_spec")(runner); require("specs.early_disconnect_spec")(runner); require("specs.persistence_spec")(runner); require("specs.authorization_spec")(runner); require("specs.recovery_spec")(runner); require("specs.durable_spec")(runner); require("specs.identity_spec")(runner); require("specs.character_ownership_spec")(runner); require("specs.account_writer_spec")(runner); require("specs.reconciliation_spec")(runner) end
    if suite == "specs.runner_spec" then require("specs.remote_gateway_spec")(runner) end
    if suite == "specs.runner_spec" then require("specs.module_host_spec")(runner) end
    if suite == "specs.runner_spec" then require("specs.module_persistence_spec")(runner) end
    if suite == "specs.runner_spec" then require("specs.module_schema_spec")(runner) end
    if suite == "specs.runner_spec" then require("specs.legacy_preflight_spec")(runner) end
    if suite == "specs.runner_spec" then require("specs.migration_approval_spec")(runner) end
    if suite == "specs.runner_spec" then require("specs.admission_spec")(runner) end
    if suite == "specs.runner_spec" then require("specs.document_spec")(runner) end
    if suite == "specs.runner_spec" then require("specs.persistence_composition_spec")(runner) end
    assert(#runner.tests > 0, "no tests registered")
    return runner:run()
end, function(message)
    return debug.traceback(tostring(message), 2)
end)

if not ok then
    io.stderr:write("TEST INFRASTRUCTURE ERROR\n", result, "\n")
    os.exit(2)
end
os.exit(result.failed == 0 and 0 or 1)
