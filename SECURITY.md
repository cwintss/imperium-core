# Security policy

Only the latest alpha is considered for fixes. There is no supported production release or response-time guarantee.

Use GitHub **Report a vulnerability** in the repository Security tab when enabled. If unavailable, open an issue requesting private contact without exploit details or sensitive data. Maintainers must enable private vulnerability reporting before public launch.

Provide the affected version, synthetic reproduction and impact. Never submit live credentials or player records. Coordinate disclosure with maintainers.

## Trust boundaries

Installed server packages/module definitions are trusted code, not a sandbox. The facade discourages accidental mutation; it cannot isolate malicious Lua. Keep server console and PostgreSQL maintenance credentials private. Native identity and server authorization must control client-triggered effects. IP addresses are diagnostic data, never authority.

Persistence uses loopback PostgreSQL, separate roles and external passfiles. Installer-created secrets are restricted to the creating user and Windows SYSTEM/Administrators. Give the server only its application passfile. Protect backups and copy them off-host.

The logger redacts recognized field names; messages remain trusted text and must never contain secrets. Duplicate-session logs may contain account IDs/IP addresses at runtime: restrict access and retention. No runtime logs are distributed.

## Validation limits

Keep external runtimes on security-maintained patch releases. The local standalone Lua 5.4.8 test interpreter has upstream bugs listed by the [Lua project](https://www.lua.org/bugs.html); a passing suite does not clear those bugs. No interpreter is shipped here. Nanos World's embedded Lua patch level was not independently established. Core does not evaluate client-supplied Lua. See the dependency audit in THIRD_PARTY_NOTICES.md.

Offline tests are not production certification. Simultaneous native duplicate clients, current-schema real operator restore, exhaustive remote registration ownership, per-module database budgets, load acceptance and host recovery remain unverified. See docs/validation.md. Historical reports and synthetic checks do not establish these results.
