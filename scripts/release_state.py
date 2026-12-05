"""Durable release intent and a per-version lock shared by all publishers."""

from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import tempfile


def digest(value):
    if not isinstance(value, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", value):
        raise ValueError(f"invalid image digest: {value!r}")
    return value


def state_directory():
    override = os.environ.get("RELEASE_STATE_DIR")
    if override:
        return Path(override).expanduser()
    base = os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state"
    return Path(base) / "nethost" / "debian"


@contextmanager
def release_lock(directory, version):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    # Always lock the same inode. The adjacent JSON record is replaced atomically.
    with (directory / f"debian-{version}.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print(f"Waiting for Debian {version} release lock", flush=True)
            fcntl.flock(lock, fcntl.LOCK_EX)
        yield lock.fileno()


def read_release(path):
    try:
        with path.open(encoding="utf-8") as stream:
            record = json.load(stream)
    except FileNotFoundError:
        return None
    if (not isinstance(record, dict) or record.get("status") not in ("pending", "published")
            or not isinstance(record.get("source"), str) or not record["source"]
            or not isinstance(record.get("destinations"), list) or not record["destinations"]
            or not all(isinstance(repo, str) and repo for repo in record["destinations"])):
        raise ValueError(f"invalid release record: {path}")
    digest(record.get("digest"))
    if "upstream_digest" in record:
        digest(record["upstream_digest"])
    return record


def recorded_digest(path):
    record = read_release(path)
    return record["digest"] if record is not None else None


def write_release(path, record):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, encoding="utf-8",
                                     delete=False) as temporary:
        staging = Path(temporary.name)
        try:
            json.dump(record, temporary, indent=2)
            temporary.write("\n")
            temporary.flush()
            os.fsync(temporary.fileno())
            os.replace(staging, path)
        finally:
            staging.unlink(missing_ok=True)
    directory_fd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)
