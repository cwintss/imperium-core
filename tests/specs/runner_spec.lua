-- SPDX-License-Identifier: MPL-2.0
local Runner = require("runner")
local function quiet() end

return function(suite)
    suite:test("Lua arithmetic and tables", function()
        local values, sum = { 2, 3, 5 }, 0
        for _, value in ipairs(values) do sum = sum + value end
        assert(sum == 10)
    end)

    suite:test("successful tests are counted", function()
        local runner = Runner.new(quiet)
        runner:test("one", function() assert(true) end)
        runner:test("two", function() assert(2 + 2 == 4) end)
        local result = runner:run()
        assert(result.total == 2 and result.passed == 2 and result.failed == 0)
    end)

    suite:test("failure is reported and later tests still run", function()
        local output, continued = {}, false
        local runner = Runner.new(function(line) output[#output + 1] = line end)
        runner:test("intentional", function() error("expected failure marker") end)
        runner:test("after failure", function() continued = true end)
        local result = runner:run()
        assert(result.total == 2 and result.passed == 1 and result.failed == 1)
        assert(continued)
        assert(output[1]:find("FAIL intentional", 1, true))
        assert(output[1]:find("expected failure marker", 1, true))
        assert(output[#output] == "TOTAL 2 | PASSED 1 | FAILED 1")
    end)

    suite:test("empty runner returns zero counts", function()
        local result = Runner.new(quiet):run()
        assert(result.total == 0 and result.passed == 0 and result.failed == 0)
    end)

    suite:test("invalid test registration is rejected", function()
        local runner = Runner.new(quiet)
        assert(not pcall(function() runner:test("", function() end) end))
        assert(not pcall(function() runner:test("invalid", false) end))
        assert(#runner.tests == 0)
    end)

    suite:test("each registered test executes once per run", function()
        local count = 0
        local runner = Runner.new(quiet)
        runner:test("once", function() count = count + 1 end)
        local result = runner:run()
        assert(count == 1 and result.total == result.passed + result.failed)
    end)
end
