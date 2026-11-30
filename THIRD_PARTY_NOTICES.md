# Third-party dependencies and notices

No third-party source library or runtime binary is vendored. Reviewed Lua/SQL/Python implementation and fixtures originate in the project and are covered by MPL-2.0; JSON encoding is implemented locally. Preserve applicable notices in future contributions.

| External component | License / terms | Distributed here |
| --- | --- | --- |
| Lua 5.4 interpreter/compiler | [MIT, Lua.org / PUC-Rio](https://www.lua.org/license.html) | No |
| PostgreSQL 17 / libpq | [PostgreSQL License](https://www.postgresql.org/about/licence/) | No |
| Python / standard library | [PSF License 2 and included component notices](https://docs.python.org/3/license.html) | No |
| Nanos World / Steam runtime | Official distributor's vendor terms; not MPL | No |
| actions/checkout v7.0.1, CI only | [MIT](https://github.com/actions/checkout/blob/3d3c42e5aac5ba805825da76410c181273ba90b1/LICENSE) | Referenced at pinned commit |

Install external programs independently under their own terms. Redistributing their sources or binaries requires their notices/licenses. CI obtains Lua from the runner distribution's package manager; it is not vendored in this framework.

## Dependency review — 2026-12-01

There are no third-party Python packages or vendored Lua libraries to resolve. External programs still require patch management. PostgreSQL 17.12 appears as a fixed release in the [official security table](https://www.postgresql.org/support/security/). The local [Python 3.15.2](https://www.python.org/downloads/release/python-3152/) includes the October security update; the documented Python minimum means a currently patched release of that series, not its original unpatched build.

Lua 5.4.8 was used to reproduce the existing offline tests, and has [documented upstream bugs](https://www.lua.org/bugs.html). Use a patched interpreter for development. This is an external-tool limitation, not a claim that every Lua bug is exploitable through this framework. Engine-supplied dependencies and their exact embedded patch levels require vendor verification; no blanket vulnerability-free claim is made.
