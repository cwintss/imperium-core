# Validation

Offline Lua tests use engine doubles. Native server startup proves loading/export composition, not real-player acceptance. Actual release results are recorded below before publication.

## Local release results — 2026-12-01

| Check | Result | Limit |
| --- | --- | --- |
| Lua 5.4.8 Core unit suite | 554/554 passed | Engine doubles |
| Lua syntax | All shipped Lua files passed luac | Syntax only |
| Migration policy | 18/18 passed; 27 hashes verified | Offline policy |
| Installer regressions | 2/2 passed | Config preservation and private file creation |
| PostgreSQL 17.12 | 75/75 existing SQL checks passed | New synthetic local cluster |
| Nanos World 1.172.0 / UE 5.7.4 | Bootstrap and persistence startup passed; both normal stop/exit 0 | Windows Playtest server, no clients |
| Base backup | pg_basebackup and pg_verifybackup passed | Local synthetic database, no restore/off-host drill |

The initial Lua export missed two generic fixture files (8 failures); the allowlist was corrected and all 554 tests rerun. An initial portable PostgreSQL run rejected a numeric test-database label in the harness; after correcting the harness, the complete 75-check run passed. Failed runs were retained in the maintainer's internal evidence, outside this distribution. These were packaging/harness failures, not suppressed tests.

CI configuration is provided. A remote Actions run must be observed separately; local success does not imply GitHub CI success. This review was performed by the release preparer, not an independent security auditor.

Run the portable README test command. Missing prerequisites fail. The intentional failure fixture must return exit 1. CI runs the same offline suite.

Optional isolated PostgreSQL check:

```sh
python -B tests/postgres_smoke.py --pg-bin '<postgres-bin>' --work '<new-disposable-directory>'
```

Requires PostgreSQL 17, free port 55432 and cluster initialization privileges. It uses a new directory and stops its cluster afterward; credentials/logs remain outside the repository.

For a targeted rerun use --cases followed by group names listed in --help. The default runs every included group. The native smoke package in tests/nanos-smoke can be copied to a separate server's Packages/core-release-smoke and loaded after Core; never install test packages on a live server.

Unperformed: full real-client gameplay, simultaneous same-account native clients, current-schema real operator restore, Linux engine integration, full load/concurrency/fault regression and off-host recovery. Historical local tests do not establish release acceptance.
