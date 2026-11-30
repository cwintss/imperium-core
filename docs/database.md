# PostgreSQL installation and operations

This Windows-first workflow creates a new isolated cluster. Install PostgreSQL 17 and Python independently; install a separate Nanos World server. No existing database is adopted or erased.

1. Copy src/imperium-core to the server's Packages/imperium-core. Server/config.json must not exist for provisioning.
2. Use a free loopback port and a new installation directory:

```powershell
python -B ops/deploy/provision.py --bin '<postgres-bin>' --root '<new-install-directory>' --database migration_lab_example --package '<server-directory>/Packages/imperium-core' --profile lab
```

The lab profile requires port 55432 and a migration_lab_* database name. For a separately reviewed installation use --profile production --database example_core --port 55433. The profile name is not readiness certification. Paths containing apostrophes/line breaks are refused.

3. On success PostgreSQL is running, 27 migrations are applied and package config is generated. Keep secrets outside repositories. Windows ACLs permit the owner, SYSTEM and Administrators; Unix directory/file modes are 0700/0600.
4. Use generated start-server.ps1 <server-directory>, which supplies only secrets/server.pgpass. Expected log: state=READY admission=OPEN. OPEN means the registration gate is available; unregistered players gain no character authority.
5. Stop Nanos with its stop command, then stop-postgres.ps1. start-postgres.ps1 starts the cluster again. Failed provisioning can leave its new cluster running; inspect that installation's log and stop only its pgdata with pg_ctl -D <new-install-directory>/pgdata -m fast stop. Do not rerun into a partial installation.

## Roles, checksums and uncertainty

MIGRATOR has installation authority through separate NOLOGIN owners. WRITE_APP, READ_APP and RECON_APP are distinct logins without direct private table writes. SQL functions enforce ownership/fence/version/receipt rules. The installer enables SCRAM, loopback HBA/listen, fsync, synchronous_commit, full_page_writes and WAL archiving.

`python -B database/migrate_cli.py check --manifest database/migrations/manifest.json` checks policy/checksums offline. CLI mutation commands intentionally require allowlisted migration_lab_* targets; provisioning uses the selected deployment profile.

Licensing/comment changes give this initial release independent checksums. Do not apply them to databases created with another bundle. Stop writers for maintenance. Released SQL must remain immutable; later changes use forward migrations.

One pinned connection holds the migration lock and commits each body with its ledger record. A lost COMMIT reply is UNKNOWN: inspect ledger/catalog before repeating. Privileged owners can modify database evidence; it is not external tamper-proof auditing.

## Trusted-console operations

Commands: imperium_register <code-or-account>, imperium_unregister <account>, imperium_pending, imperium_recovery, imperium_settle <operation-id>, imperium_slots <account> <1-3>, imperium_character_delete <id>, imperium_character_restore <id>, imperium_characters <account>.

These use maintenance authority and must never become unguarded client events. Startup recovery uses liveness evidence; time alone does not prove writer death. Receipt resolution/orphan abort must retain ownership/fence/integrity checks. Never clear uncertain intents as a workaround.

## Backups

Generated backup.ps1 -Target <backup-directory> [-Offsite <second-directory>] invokes pg_basebackup and pg_verifybackup. Use a dedicated target: pruning removes older base-* backup directories. Protect backups and archived WAL; a second local directory is not off-host durability. Keep WAL at least as old as the oldest retained backup.

Use the PostgreSQL 17 recovery manual to configure restore_command/targets and perform restore drills. Archive timeout and snapshot defaults are settings, not guaranteed RPO/RTO. Monitor retention/capacity for terminal records, audit tables and WAL. OS services, firewall, monitoring and off-host storage remain operator tasks.
