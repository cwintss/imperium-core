# SPDX-License-Identifier: MPL-2.0
"""Daily PostgreSQL base backup . Standard library only; Windows and Linux.

    python base_backup.py --bin <pg bin> --host 127.0.0.1 --port 5432 --user <replication role>
                          --target <backup root> [--offsite <second root>] [--keep 7]

Writes <target>/base-YYYYMMDD-HHMMSS (plain format, WAL streamed, backup_manifest),
verifies it with pg_verifybackup, optionally copies it to --offsite, and prunes all but the
newest --keep verified backups in each root. The password comes from PGPASSFILE only.
WAL needed between base backups comes from the archive (wal_archive.py); keep archived WAL
at least as old as the oldest kept base backup.
"""
import argparse
import shutil
import subprocess
import sys
import time
from pathlib import Path


def run(*args):
    result = subprocess.run([str(a) for a in args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    text = (result.stdout or b"").decode("utf-8", "replace")
    if result.returncode != 0:
        raise SystemExit(f"{Path(str(args[0])).name} failed ({result.returncode}): {text.strip()[-400:]}")
    return text


def prune(root, keep):
    backups = sorted(p for p in Path(root).glob("base-*") if (p / "backup_manifest").is_file())
    for old in backups[:-keep]:
        shutil.rmtree(old)
    return [p.name for p in backups[-keep:]]


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5432)
    parser.add_argument("--user", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--offsite")
    parser.add_argument("--keep", type=int, default=7)
    args = parser.parse_args(argv)
    if args.keep < 1:
        raise SystemExit("--keep must be >= 1")
    binary = Path(args.bin)
    exe = ".exe" if sys.platform == "win32" else ""
    stamp = time.strftime("%Y%m%d-%H%M%S")
    target = Path(args.target) / f"base-{stamp}"
    target.parent.mkdir(parents=True, exist_ok=True)
    if args.offsite:
        Path(args.offsite).mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    run(binary / f"pg_basebackup{exe}", "-h", args.host, "-p", args.port, "-U", args.user, "-w",
        "-D", target, "-Fp", "-X", "stream", "-c", "fast", "--manifest-checksums=SHA256")
    run(binary / f"pg_verifybackup{exe}", target)
    print(f"BASE_BACKUP {target} verified seconds={time.monotonic() - started:.1f}")
    if args.offsite:
        copy = Path(args.offsite) / target.name
        shutil.copytree(target, copy)
        run(binary / f"pg_verifybackup{exe}", "-n", copy)
        print(f"OFFSITE {copy} verified")
        print("KEPT_OFFSITE", ",".join(prune(args.offsite, args.keep)))
    print("KEPT", ",".join(prune(args.target, args.keep)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
