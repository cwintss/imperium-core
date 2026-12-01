# IMPERIUM CORE

A free and open-source modular roleplay framework for Nanos World, licensed under the Mozilla Public License 2.0.

https://nanos-world.com/store/packages/imperium-core

**0.1.0-alpha.1 — experimental, fresh installations only.** APIs and database formats may change. Production readiness, player capacity and performance guarantees have not been established.

Nanos World is under development and is not in its final form. [Official Nanos World community](https://discord.nanos-world.com/).

## Purpose and existing features

IMPERIUM CORE gives server developers common lifecycle, identity, authorization and persistence building blocks so packages can share consistent session and data rules.

- Server-only bootstrap, read-only `IMPERIUM` facade, strict configuration and structured logging.
- Native account/session binding, stale-handle retirement and duplicate-session protection.
- Optional PostgreSQL character ownership, fenced writers, durable intents, receipts, history, snapshots and recovery.
- Registration gate when persistence is configured, plus trusted server-console administration.
- Module dependency/lifecycle management, declared capabilities, remote payload schemas and rate limits.
- Versioned character documents, module data primitives, offline migration tooling and backup helpers.
- Lua unit tests and Python migration-policy checks.

The module catalog is empty. Developers implement their own game packages. Advanced operator-security and module-migration primitives require explicit server-side composition; they are not an installed administration application.

## Architecture

`src/imperium-core` is an independent Nanos World **script** package. `Index.lua` composes configuration, runtime, sessions and identity, and optionally persistence/admission. Services use explicit dependencies and reject retired contexts. Database mutations use reviewed SQL functions and separate roles. Transactions run within individual SQL calls rather than assuming pool connection affinity. [Architecture and API](docs/development.md).

## Compatibility and dependencies

| Component | Requirement / verification |
| --- | --- |
| Nanos World | Package compatibility floor `1.170`; release engine results are in [validation](docs/validation.md). The floor does not prove every later version works. |
| Lua tests | Lua **5.4** and matching luac; tested locally with 5.4.8 |
| Tooling | Python 3.11+ standard library; local interpreter 3.15.2 |
| Optional persistence | PostgreSQL 17 and matching libpq; local version 17.12 |
| Bundled libraries | None; no LuaRocks, pip or npm dependencies |

Install external programs from official channels under their own terms. No engine, Steam, database or interpreter binaries are distributed. [Dependency notices](THIRD_PARTY_NOTICES.md).

## Installation and first start

1. Download the release sources or clone this repository.
2. Copy `src/imperium-core` into a separately installed server's `Packages/imperium-core`.
3. Copy `examples/config.bootstrap.example.json` to `Packages/imperium-core/Server/config.json`.
4. Add `"imperium-core"` to `[game].packages` in the server's `Config.toml`, keeping valid map/game settings. For local evaluation set `ip = "127.0.0.1"` and `announce = false` under `[discover]`.
5. From the server directory run `NanosWorldServer.exe` on Windows or the official launcher on Linux.

Expected bootstrap log: `state=RUNNING`. Persistence is `NOT_CONFIGURED`; Core admission status is `CLOSED`. CLOSED is a Core service status, **not a network firewall or universal connection veto**. Keep evaluation bound to loopback.

Nanos loads `Server/Index.lua` as the entry point. Running it in standalone Lua is not a server installation. Offline tests use explicit engine doubles.

## Configuration and persistence

`Server/config.json` is ignored by Git. Schema 1 starts without PostgreSQL; schema 2 enables persistence with loopback connection metadata. Passwords come from an external libpq passfile through `PGPASSFILE`, never package configuration.

Follow [database installation](docs/database.md) for a **new isolated installation**. The installer refuses existing installation roots or package configs. The profile name `production` is not production certification. This release has its own migration checksums and is not an upgrade bundle for databases from another distribution.

## API example

A dependent script package declares `packages_requirements = ["imperium-core"]` in its `[script]` metadata. Its server entry can use:

```lua
assert(IMPERIUM.GetState() == "RUNNING")
local log = assert(IMPERIUM.GetLogger("Example"))
log.Info("package started", { count = 1 })
local config = assert(IMPERIUM.GetConfig()) -- independent snapshot
local sessions = assert(IMPERIUM.GetSessions())
local count = sessions.Count()
```

With persistence, `GetCharacters()` exposes List, Slots, Create, Enter, Save and Leave. Pass native engine Players from trusted server events; client data cannot establish authority. [Contracts and examples](docs/development.md).

## Tests

Install Python and Lua 5.4/luac, then run from this repository:

```sh
python -B tools/test.py --lua lua5.4 --luac luac5.4
python -B tools/release.py verify
```

On Windows supply full paths to installed Lua executables. The runner checks Lua syntax, compiles Python without bytecode output, runs Core unit tests, verifies failure-exit behavior, checks the 27-migration bundle and runs migration-policy/installer regression tests. Failures and missing tools cause a nonzero exit. [Optional PostgreSQL and engine validation](docs/validation.md).

## Contributions

Use GitHub issues for reproducible bugs/proposals and pull requests for changes. Read [CONTRIBUTING](CONTRIBUTING.md), [CODE_OF_CONDUCT](CODE_OF_CONDUCT.md) and [SECURITY](SECURITY.md). Do not post credentials, player data or identifying logs.

## Known limitations

- Alpha APIs, Windows-first provisioning, loopback-only database configuration; Linux engine integration is unverified.
- No enabled modules or bundled game content. Full operator workflows are not composed by bootstrap.
- Simultaneous same-account native clients have not been tested; unit tests cover the policy.
- Complete per-module database concurrency budgets, remote registration ownership and large-server load acceptance remain open.
- Off-host backup durability/recovery time need operator drills. Terminal records, audit tables and WAL need a monitored retention policy.
- UNKNOWN persistence outcomes require receipt/recovery investigation. Do not treat them as confirmed failure or repeat writes with new operation IDs.

## License

[MPL-2.0](LICENSE). Free commercial and noncommercial use is permitted under the license. Preserve notices and make covered source modifications available when required on distribution. Separate files in a larger work may use other licenses; see the [official Mozilla FAQ](https://www.mozilla.org/en-US/MPL/2.0/FAQ/). No additional commercial-use or competing-server restriction applies.
