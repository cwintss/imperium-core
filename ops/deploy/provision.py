# SPDX-License-Identifier: MPL-2.0
"""IMPERIUM CORE fresh-install provisioning (Windows first; standard library only).

    python provision.py --bin <pg bin> --root <install dir> --database <name> [--port 55432]
                        --package <nanos server Packages/imperium-core dir> [--snapshot-every 50]

Creates, under --root (which must not exist yet):
  pgdata/             new PostgreSQL cluster: scram-sha-256, listen 127.0.0.1 only, pg_hba loopback only,
                      fsync/synchronous_commit/full_page_writes on, WAL archiving (archive_timeout=300)
  wal-archive/        local WAL archive
  secrets/admin.pgpass    superuser + backup (replication) role, operator use only
  secrets/server.pgpass   WRITE_APP / READ_APP / RECON_APP, given to nanos via PGPASSFILE
  start-postgres.ps1, stop-postgres.ps1, start-server.ps1 <server dir> [nanos args], backup.ps1
and writes <package>/Server/config.json (schema 2, persistence enabled, no credentials).
Every migration is applied through the normal engine. Nothing is registered as a Windows
service and no firewall rule is touched: those stay operator steps.
--profile lab (default) needs a migration_lab_* database on 127.0.0.1:55432. --profile production
installs any other loopback database name/port: the superuser marks the database before
migrations and 0026 records the profile for run-time guards. This is not production certification.
"""
import argparse
import csv
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "database"))
from libpq_connection import Connection  # noqa: E402
from migration import Migrator, literal, load_package  # noqa: E402

LOGINS = ("MIGRATOR", "WRITE_APP", "READ_APP", "RECON_APP")
SERVER_LOGINS = ("WRITE_APP", "READ_APP", "RECON_APP")


def private_directory(path):
    path.mkdir(mode=0o700)
    if os.name == "nt":
        result = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"],
                                capture_output=True, text=True, check=True)
        sid = next(csv.reader(result.stdout.splitlines()))[1]
        if not re.fullmatch(r"S-1-[0-9-]+", sid):
            raise SystemExit("unable to determine the install owner's SID")
        result = subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r",
            f"*{sid}:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"],
            capture_output=True, check=False)
        if result.returncode:
            raise SystemExit("unable to restrict the secrets directory ACL")
    else:
        path.chmod(0o700)


def write_private(path, text):
    # Exclusive creation prevents overwrites and symlink following.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii", newline="\n") as stream:
        stream.write(text)


def slash(path):
    return str(path).replace("\\", "/")


def run(work, *args, timeout=180):
    # File, not pipe: a postmaster started by pg_ctl inherits handles and would hold a pipe open.
    with tempfile.TemporaryFile(dir=work) as out:
        p = subprocess.run([str(a) for a in args], stdout=out, stderr=subprocess.STDOUT, timeout=timeout,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        out.seek(0)
        text = out.read().decode("utf-8", "replace")
    if p.returncode != 0:
        raise SystemExit(f"{Path(str(args[0])).name} failed ({p.returncode}): {text[-500:]}")
    return text


def ps_quote(value):
    return "'" + str(value).replace("'", "''") + "'"


def provision(args):
    binary, root, port, database = Path(args.bin), Path(args.root), args.port, args.database
    if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", database):
        raise SystemExit("invalid database name")
    lab_name = database.startswith("migration_lab_")
    if args.profile == "lab" and not (lab_name and port == 55432):
        raise SystemExit("profile lab needs a migration_lab_* database on port 55432")
    if args.profile == "production" and lab_name:
        raise SystemExit("profile production must not use a migration_lab_* database name")
    if root.exists():
        raise SystemExit(f"{root} already exists; provisioning never overwrites an install")
    package = Path(args.package)
    if not (package / "Server/Index.lua").is_file():
        raise SystemExit("--package must be the imperium-core package directory")
    config_path = package / "Server/config.json"
    if config_path.exists() or config_path.is_symlink():
        raise SystemExit("config.json already exists; use a fresh package copy")
    if not 1 <= port <= 65535 or not 0 <= args.snapshot_every <= 999999:
        raise SystemExit("invalid port or snapshot interval")
    if any(c in str(p) for p in (root, binary, ROOT, Path(sys.executable)) for c in "'\r\n"):
        raise SystemExit("installation paths must not contain apostrophes or line breaks")
    exe = ".exe" if os.name == "nt" else ""
    data, archive, vault = root / "pgdata", root / "wal-archive", root / "secrets"
    for directory in (root, archive):
        directory.mkdir(parents=True)
    private_directory(vault)
    migrations = load_package(ROOT / "database/migrations/manifest.json")
    keys = set(re.findall(r"__([A-Z_]+)__", "\n".join(m.sql for m in migrations))) | {"MIGRATOR"}
    prefix = args.role_prefix
    roles = {key: f"{prefix}{key.lower()}" for key in keys}
    backup_role = f"{prefix}backup"
    secret = {key: secrets.token_hex(24) for key in (*LOGINS, "ADMIN", "BACKUP")}

    host = "127.0.0.1"
    admin_pass, server_pass = vault / "admin.pgpass", vault / "server.pgpass"
    write_private(admin_pass, f"{host}:{port}:*:imperium_admin:{secret['ADMIN']}\n"
                          f"{host}:{port}:replication:{backup_role}:{secret['BACKUP']}\n"
                          f"{host}:{port}:{database}:{roles['MIGRATOR']}:{secret['MIGRATOR']}\n")
    write_private(server_pass, "".join(f"{host}:{port}:{database}:{roles[k]}:{secret[k]}\n" for k in SERVER_LOGINS))
    for key in tuple(os.environ):
        if key.upper().startswith("PG"):
            del os.environ[key]
    os.environ["PGPASSFILE"] = str(admin_pass)

    pwfile = vault / "init-password"
    write_private(pwfile, secret["ADMIN"] + "\n")
    try:
        run(root, binary / f"initdb{exe}", "-D", data, "-U", "imperium_admin", "--auth=scram-sha-256",
            "--pwfile", pwfile, "-E", "UTF8", "--locale=C")
    finally:
        pwfile.unlink(missing_ok=True)
    logins = ",".join(roles[k] for k in LOGINS)
    (data / "pg_hba.conf").write_text(
        "# IMPERIUM: loopback only, scram-sha-256 only, everything else rejected.\n"
        f"host postgres,{database} imperium_admin 127.0.0.1/32 scram-sha-256\n"
        f"host replication {backup_role} 127.0.0.1/32 scram-sha-256\n"
        f"host {database} {logins} 127.0.0.1/32 scram-sha-256\n"
        "host all all 0.0.0.0/0 reject\n"
        "host all all ::/0 reject\n", encoding="ascii")
    archive_command = (f'"{slash(sys.executable)}" "{slash(ROOT / "ops/pg-backup/wal_archive.py")}" archive "%p" '
                       f'"{slash(archive)}" "%f"')
    with (data / "postgresql.conf").open("a", encoding="utf-8") as conf:
        conf.write("\n# IMPERIUM provisioning\n"
                   f"listen_addresses = '127.0.0.1'\nport = {port}\n"
                   "password_encryption = 'scram-sha-256'\n"
                   "fsync = on\nsynchronous_commit = on\nfull_page_writes = on\n"
                   "wal_level = replica\narchive_mode = on\narchive_timeout = 300\n"
                   f"archive_command = '{archive_command}'\n"
                   "idle_in_transaction_session_timeout = '60s'\n"
                   "tcp_keepalives_idle = 60\ntcp_keepalives_interval = 10\ntcp_keepalives_count = 6\n")
    log = root / "postgres.log"
    run(root, binary / f"pg_ctl{exe}", "-D", data, "-w", "-t", "60", "-l", log, "start")

    def admin(sql, db="postgres"):
        h = Connection(binary, db, "imperium_admin", port)
        try:
            return h.q(sql)
        finally:
            h.close()

    for key, name in sorted(roles.items()):
        base = f"CREATE ROLE {name} NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS "
        admin(base + (f"LOGIN PASSWORD {literal(secret[key])}" if key in LOGINS else "NOLOGIN"))
    admin(f"CREATE ROLE {backup_role} NOSUPERUSER NOCREATEDB NOCREATEROLE REPLICATION NOBYPASSRLS "
          f"LOGIN PASSWORD {literal(secret['BACKUP'])}")
    for key in roles:
        if key in {"OWNER", "FN"} or key.endswith("_FN"):
            admin(f"GRANT {roles[key]} TO {roles['MIGRATOR']}")
    admin(f"CREATE DATABASE {database} OWNER {roles['MIGRATOR']}")
    admin(f"REVOKE ALL ON DATABASE {database} FROM PUBLIC; GRANT CONNECT ON DATABASE {database} TO {logins}", database)
    if args.profile == "production":
        # Read by the migration guards at migration time; 0026 records it in an OWNER-only table
        # that run-time guards use (a session-level GUC is never trusted at run time).
        admin(f"ALTER DATABASE {database} SET imperium.deployment_profile = 'production'")
    migrator = Migrator(lambda: Connection(binary, database, roles["MIGRATOR"], port), migrations, roles,
                        allow_database=database)
    applied = migrator.apply()
    if applied[-1] != (len(migrations), "APPLIED"):
        raise SystemExit(f"migrations did not reach v{len(migrations)}: {applied[-1]}")
    if args.snapshot_every:
        admin(f"UPDATE imperium_protection.policy SET snapshot_every_versions={int(args.snapshot_every)} WHERE singleton",
              database)
    # the session ownership policy: one character per account; the administration raises it to 3.
    admin(f"UPDATE private.character_policy SET default_slots={int(args.default_slots)} WHERE singleton", database)

    (package / "Server/config.json").write_text(json.dumps({
        "schema_version": 2, "runtime": {"profile": "production"}, "logging": {"level": "INFO"},
        "persistence": {"enabled": True, "host": host, "port": port, "database": database,
                        "roles": {"write": roles["WRITE_APP"], "read": roles["READ_APP"], "recon": roles["RECON_APP"]},
                        "pool": {"write": 4, "read": 2}}}, indent=2) + "\n", encoding="utf-8")

    pg_ctl = binary / f"pg_ctl{exe}"
    (root / "start-postgres.ps1").write_text(
        f"& {ps_quote(pg_ctl)} -D {ps_quote(data)} -w -t 60 -l {ps_quote(log)} start\n", encoding="utf-8")
    (root / "stop-postgres.ps1").write_text(
        f"& {ps_quote(pg_ctl)} -D {ps_quote(data)} -w -t 60 -m fast stop\n", encoding="utf-8")
    (root / "start-server.ps1").write_text(
        "# Usage: start-server.ps1 <server dir> [NanosWorldServer arguments...]\n"
        "# No param block on purpose: nanos options such as --ip pass through untouched.\n"
        "if ($args.Count -lt 1) { Write-Error 'server directory required'; exit 2 }\n"
        "$ServerDir = $args[0]\n"
        "$rest = @($args | Select-Object -Skip 1)\n"
        "# Persistence passwords reach nanos only through libpq's PGPASSFILE.\n"
        f"$env:PGPASSFILE = {ps_quote(server_pass)}\n"
        "Set-Location $ServerDir\n"
        "& (Join-Path $ServerDir 'NanosWorldServer.exe') @rest\n"
        "exit $LASTEXITCODE\n", encoding="utf-8")
    (root / "backup.ps1").write_text(
        "param([Parameter(Mandatory=$true)][string]$Target,[string]$Offsite,[int]$Keep=7)\n"
        f"$env:PGPASSFILE = {ps_quote(admin_pass)}\n"
        f"$a = @({ps_quote(ROOT / 'ops/pg-backup/base_backup.py')},'--bin',{ps_quote(binary)},'--port','{port}',"
        f"'--user','{backup_role}','--target',$Target,'--keep',$Keep)\n"
        "if ($Offsite) { $a += @('--offsite',$Offsite) }\n"
        f"& {ps_quote(sys.executable)} -B @a\nexit $LASTEXITCODE\n", encoding="utf-8")
    summary = {"root": str(root), "database": database, "port": port, "profile": args.profile,
               "migrations": len(migrations),
               "roles": {k: roles[k] for k in SERVER_LOGINS}, "backup_role": backup_role,
               "snapshot_every_versions": args.snapshot_every, "default_slots": args.default_slots,
               "config": str(package / "Server/config.json")}
    (root / "install.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", required=True)
    parser.add_argument("--root", required=True)
    parser.add_argument("--database", required=True)
    parser.add_argument("--port", type=int, default=55432)
    parser.add_argument("--package", required=True)
    parser.add_argument("--role-prefix", default="imperium_")
    parser.add_argument("--snapshot-every", type=int, default=50)
    parser.add_argument("--default-slots", type=int, choices=(1, 2, 3), default=1)
    parser.add_argument("--profile", choices=("lab", "production"), default="lab",
                        help="production: loopback-only deployment profile, not production certification")
    args = parser.parse_args(argv)
    if not re.fullmatch(r"[a-z][a-z0-9_]{0,20}", args.role_prefix):
        raise SystemExit("invalid --role-prefix")
    print(json.dumps(provision(args), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
