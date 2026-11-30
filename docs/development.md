# Development and API

## Composition

Index.lua prepares configuration/logging before RUNNING, then binds Session/PlayerIdentity. Schema 2 optionally composes fenced AccountWriter, ownership, lifecycle, admission and recovery. Database tooling is offline; ops helpers handle optional fresh installs and backups.

The read-only IMPERIUM facade provides GetState, GetConfig, GetLogger, GetSessions, GetPersistenceState, GetAdmission and GetCharacters. Use dot syntax. Unload retires cached services/loggers; do not reuse handles across reloads. GetConfig returns an independent snapshot.

## Character API

Server-side native admitted Players are required. IDs/versions are decimal strings; preserve them as strings.

```lua
local characters, why = IMPERIUM.GetCharacters()
if not characters then return end
characters.List(player, function(list, reason)
    if not list then return end
    -- Display list through your own package.
end)
local id, reason = characters.Create(player, { name = "Example" })
if id then
    local active, enterReason = characters.Enter(player, id)
    if active then
        characters.Save(player, active.document, function(outcome)
            -- COMMITTED confirms the operation; UNKNOWN needs recovery.
        end)
    end
end
```

Supply a valid player from a trusted engine event and your own input validation/workflow. Create/Enter may return nil/reason. Slots(player, callback) reports slot availability; Leave(player) releases lifecycle state. Save prevents simultaneous saves for one entered character. The dependent game package owns its save cadence. Do not retry uncertain operations using new intent IDs.

Documents contain plain core/modules objects. Module sections have a positive version and plain data object. The validator bounds bytes/module count, preserves unknown sections and supports registered validators/migrations. Supply acyclic serializable server tables; empty Lua tables encode as JSON objects.

## Modules and remote routes

ModuleCatalog.lua is an empty reviewed composition table. ModuleHost manages declared dependencies, activation, capabilities, route policy and cleanup. Module data/migration planning are separate primitives. Adding a catalog entry does not automatically register document validators in Persistence.Start, whose module definitions start empty.

RemoteGateway validates one schema-bound payload, resolves native sender identity, bounds sessions/routes and rate-limits requests. Revalidate permission at the side effect using the authorized-effect callback. A package is trusted Lua, not a security sandbox. Clean up routes, subscriptions and timers on unload.

OperatorSecurity requires explicit server-held binder/action connections and role provisioning. It is not client-exported or automatically started. Trusted-console registration and recovery are composed only with READY persistence.

## Changes

Run the README checks and add failing behavioral regressions before changing integrity/security rules. Use synthetic data and cover error, timeout and retirement paths. Once released, migration checksums are immutable; append reviewed SQL. This alpha bundle is fresh-install only.
