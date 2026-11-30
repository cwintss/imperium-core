-- SPDX-License-Identifier: MPL-2.0
-- Standalone, synchronous Lua 5.4 test runner. No engine APIs.
local Runner = {}
Runner.__index = Runner

function Runner.new(write)
    assert(write == nil or type(write) == "function", "writer must be a function")
    return setmetatable({ tests = {}, write = write or print }, Runner)
end

function Runner:test(name, fn)
    assert(type(name) == "string" and name ~= "", "test name must be non-empty")
    assert(type(fn) == "function", "test body must be a function")
    self.tests[#self.tests + 1] = { name = name, fn = fn }
end

function Runner:run()
    local result = { total = #self.tests, passed = 0, failed = 0 }
    for _, test in ipairs(self.tests) do
        local ok, err = xpcall(test.fn, function(message)
            return debug.traceback(tostring(message), 2)
        end)
        if ok then
            result.passed = result.passed + 1
            self.write("PASS " .. test.name)
        else
            result.failed = result.failed + 1
            self.write("FAIL " .. test.name .. "\n" .. err)
        end
    end
    self.write(string.format("TOTAL %d | PASSED %d | FAILED %d",
        result.total, result.passed, result.failed))
    return result
end

return Runner
