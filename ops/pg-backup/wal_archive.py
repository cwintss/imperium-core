# SPDX-License-Identifier: MPL-2.0
"""PostgreSQL WAL archive/restore helper . Standard library only; Windows and Linux.

postgresql.conf:
    archive_mode = on
    archive_timeout = 300            # RPO <= 5 minutes on a quiet server
    archive_command = '"<python>" "<this file>" archive "%p" "<archive dir>" "%f"'
recovery (restore/PITR):
    restore_command = '"<python>" "<this file>" restore "<archive dir>" "%f" "%p"'

archive: copies to a temporary name, fsyncs, then renames. An existing file with the same
content is accepted (retry after a lost reply); different content is refused (exit 1), as
the PostgreSQL documentation requires. restore: exit 1 when the segment is absent.
"""
import hashlib
import os
import shutil
import sys
from pathlib import Path


def digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def fsync_dir(path):
    if os.name == "nt":
        return  # NTFS directory entries are durable after MoveFileEx; no directory fsync on Windows.
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def archive(source, directory, name):
    source, directory = Path(source), Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / name
    if target.exists():
        return 0 if digest(target) == digest(source) else 1
    temporary = directory / (name + ".partial")
    with open(source, "rb") as read, open(temporary, "wb") as write:
        shutil.copyfileobj(read, write, 1 << 20)
        write.flush()
        os.fsync(write.fileno())
    os.replace(temporary, target)
    fsync_dir(directory)
    return 0


def restore(directory, name, destination):
    source = Path(directory) / name
    if not source.is_file():
        return 1
    shutil.copyfile(source, destination)
    return 0


def main(argv):
    if len(argv) == 5 and argv[1] == "archive":
        return archive(argv[2], argv[3], argv[4])
    if len(argv) == 5 and argv[1] == "restore":
        return restore(argv[2], argv[3], argv[4])
    sys.stderr.write("usage: wal_archive.py archive <%p> <dir> <%f> | restore <dir> <%f> <%p>\n")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
