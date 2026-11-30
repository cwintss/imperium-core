# IMPERIUM CORE package

Experimental 0.1.0-alpha.1 script package for Nanos World. MPL-2.0; see LICENSE.

Nanos World is under development and is not in its final form.
Official community: https://discord.nanos-world.com/

Extract this ZIP into your server's Packages/imperium-core directory, so Package.toml
and Server/ are immediately inside that directory. It includes a safe bootstrap
config with PostgreSQL disabled. Add imperium-core to [game].packages in the
server Config.toml, preserve valid game/map settings, and start the server normally.
Use loopback binding and announce=false for local evaluation.

Expected: RUNNING, NOT_CONFIGURED persistence, CLOSED Core admission status.
CLOSED is not a network firewall. No game modules or content are enabled.

Complete readable sources, installation documentation, optional PostgreSQL tooling,
tests and known limitations: https://github.com/cwintss/imperium-core

Free commercial and noncommercial use is permitted under MPL-2.0. External engine
and database software is installed independently under its own terms. Preserve
notices and comply with covered-source distribution obligations. There is no
production-readiness or capacity guarantee.
