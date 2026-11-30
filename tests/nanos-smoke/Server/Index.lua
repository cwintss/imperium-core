-- SPDX-License-Identifier: MPL-2.0
assert(IMPERIUM.GetState() == "RUNNING", "Core did not start")
local config = assert(IMPERIUM.GetConfig())
local enabled = config.persistence and config.persistence.enabled
assert(IMPERIUM.GetPersistenceState() == (enabled and "READY" or "NOT_CONFIGURED"))
assert(IMPERIUM.GetAdmission() == (enabled and "OPEN" or "CLOSED"))
local sessions = assert(IMPERIUM.GetSessions())
assert(sessions.Count() == 0)
local original = config.logging.level
config.logging.level = "ERROR"
assert(IMPERIUM.GetConfig().logging.level == original)
local log = assert(IMPERIUM.GetLogger("ReleaseSmoke"))
assert(log.Info("native startup verified"))
if enabled then
    local characters = assert(IMPERIUM.GetCharacters())
    assert(type(characters.Create) == "function" and type(characters.Save) == "function")
else
    assert(IMPERIUM.GetCharacters() == nil)
end
Console.Log("[CORE-RELEASE-SMOKE] PASS " .. (enabled and "PERSISTENCE" or "BOOTSTRAP"))
