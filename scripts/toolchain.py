"""Build Debian's development toolchain with real APT/dpkg on every target CPU."""

from concurrent.futures import ThreadPoolExecutor
import copy
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import uuid


# Runtime mounts and installation logs are excluded by toolchain.sh as well.
EXCLUDED = {
    ".", "proc", "sys", "dev", "run", "tmp", "nethost-build", ".dockerenv", ".containerenv",
    "etc/hosts", "etc/hostname", "etc/resolv.conf", "var/log", "var/cache/apt",
    "var/cache/ldconfig", "var/lib/apt/lists",
}


def file_hash(stream):
    checksum = hashlib.sha256()
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        checksum.update(chunk)
    return checksum.hexdigest()


def name_of(path):
    return path[2:] if path.startswith("./") else path


def included(path):
    return path not in EXCLUDED and not any(path.startswith(excluded + "/") for excluded in EXCLUDED)


def signature(archive, member):
    content = file_hash(archive.extractfile(member)) if member.isfile() else None
    target = name_of(member.linkname) if member.islnk() else member.linkname
    return member.type, member.mode, member.uid, member.gid, target, content


def delta(blobs, layers, archive_path, work):
    # Compare metadata and contents, not mtimes. APT preserves package archive mtimes
    # and rewrites some existing files with installation-time metadata.
    before = {}
    for layer in layers:
        with tarfile.open(blobs / layer["digest"][7:], "r|*") as archive:
            for member in archive:
                name = name_of(member.name)
                if included(name):
                    if Path(name).name.startswith(".wh."):
                        raise ValueError("unexpected whiteout in pinned Debian/Tini input")
                    before[name] = signature(archive, member)

    raw = work / (archive_path.stem + ".diff.tar")
    with tarfile.open(archive_path) as archive, tarfile.open(raw, "w", format=tarfile.PAX_FORMAT) as out:
        entries = {name_of(m.name): m for m in archive if included(name_of(m.name))}
        # OCI whiteouts delete only the highest missing ancestor.
        missing = before.keys() - entries.keys()
        for name in sorted(missing):
            path = Path(name)
            if not any(str(parent) in missing for parent in path.parents):
                out.addfile(tarfile.TarInfo(str(path.with_name(".wh." + path.name))))
        # GNU tar links to the first regular entry it visited. Lexical sorting of
        # the delta can move a hard link ahead of its target across directories.
        def order(item):
            name, member = item
            return member.islnk() and name < name_of(member.linkname), name

        for name, member in sorted(entries.items(), key=order):
            if signature(archive, member) == before.get(name):
                continue
            info = copy.copy(member)
            info.name, info.mtime, info.uname, info.gname = name, 0, "", ""
            info.pax_headers = {}
            if member.islnk():
                info.linkname = name_of(member.linkname)
            out.addfile(info, archive.extractfile(member) if member.isfile() else None)

    compressed = raw.with_suffix(".gz")
    with raw.open("rb") as source, compressed.open("wb") as target:
        with gzip.GzipFile(filename="", mode="wb", fileobj=target, mtime=0, compresslevel=6) as stream:
            shutil.copyfileobj(source, stream, 1024 * 1024)
    with raw.open("rb") as source, compressed.open("rb") as target:
        diff_id, checksum = "sha256:" + file_hash(source), file_hash(target)
    size = compressed.stat().st_size
    shutil.move(str(compressed), str(blobs / checksum))
    raw.unlink()
    return {"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "size": size, "digest": "sha256:" + checksum}, diff_id


def docker_build(arch, child, directory, work):
    platform = "/".join(child["platform"][key] for key in ("os", "architecture", "variant") if key in child["platform"])
    label = "localhost/nethost-debian-build:" + uuid.uuid4().hex
    archive = work / (arch + ".oci.tar")
    subprocess.run(["regctl", "image", "export", "--platform", platform, "--name", label,
                    f"ocidir://{directory}@{child['digest']}", str(archive)], check=True)
    subprocess.run(["docker", "image", "load", "--input", str(archive)], check=True)
    try:
        subprocess.run(["docker", "run", "--rm", "--platform", platform, "--mount",
                        f"type=bind,src={work},dst=/nethost-build", "--entrypoint", "/bin/sh",
                        label, "/nethost-build/toolchain.sh", "install", arch], check=True)
    finally:
        subprocess.run(["docker", "image", "rm", label], check=True)
        archive.unlink()


def build_toolchain_layers(directory, children):
    """Return {child digest: (additional OCI layer descriptor, uncompressed digest)}."""
    from tini_image import ARCHITECTURES

    directory = Path(directory).resolve()
    blobs = directory / "blobs" / "sha256"
    by_arch = {}
    layers = {}
    for child in children:
        p = child["platform"]
        arch = ARCHITECTURES[p["architecture"], p.get("variant", "")]
        by_arch[arch] = child
        manifest = json.loads((blobs / child["digest"][7:]).read_bytes())
        layers[arch] = manifest["layers"]

    apple = sys.platform == "darwin" and shutil.which("container")
    with tempfile.TemporaryDirectory(prefix="nethost-toolchain-") as temporary:
        work = Path(temporary).resolve()
        shutil.copyfile(Path(__file__).with_suffix(".sh"), work / "toolchain.sh")
        if apple:
            if os.uname().machine != "arm64":
                raise ValueError("Apple Container requires an arm64 Mac; use a multi-platform Docker runner")
            # Each group runs in a separate native VM. QEMU/binary format registrations
            # disappear when it exits and never alter host or CI kernel settings.
            helper = "docker.io/library/debian@" + by_arch["arm64"]["annotations"]["org.opencontainers.image.base.digest"]
            for arch, manifests in layers.items():
                (work / (arch + ".layers")).write_text("".join(m["digest"][7:] + "\n" for m in manifests))
            groups = [("riscv64", "arm64"), ("s390x", "amd64"), ("ppc64el", "armhf")]

            def run(group):
                subprocess.run(["container", "run", "--rm", "--memory", "3G", "--cpus", "3",
                                "--cap-add", "SYS_ADMIN", "--cap-add", "SYS_CHROOT",
                                "-v", f"{directory}:/layout:ro", "-v", f"{work}:/nethost-build",
                                helper, "/bin/sh", "/nethost-build/toolchain.sh", "emulate", *group], check=True)

            with ThreadPoolExecutor(len(groups)) as pool:
                list(pool.map(run, groups))
        else:
            # Standard Linux Docker runners execute targets natively or via their
            # configured binfmt emulators. No privileged Docker container is needed.
            for arch, child in by_arch.items():
                docker_build(arch, child, directory, work)
        return {child["digest"]: delta(blobs, layers[arch], work / (arch + ".tar"), work)
                for arch, child in by_arch.items()}
