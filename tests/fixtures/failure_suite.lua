-- SPDX-License-Identifier: MPL-2.0
-- Explicit opt-in fixture: must return process exit code 1.
return function(suite)
    suite:test("fixture pass before failure", function() assert(1 + 1 == 2) end)
    suite:test("fixture intentional failure", function()
        assert(false, "intentional failure for exit-code verification")
    end)
    suite:test("fixture pass after failure", function() assert(true) end)
end
