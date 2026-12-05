"""Derive the Debian 13 runtime and development images from immutable OCI indexes."""

import gzip
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tarfile
from urllib.request import urlopen

from release_state import digest
from toolchain import build_toolchain_layers


PACKAGE_VERSION = "0.19.0-3+b8"
# Debian 13.8 Release (SHA-256 4a04448a82727a76452dbe2473b50f3d1f9ec5421fe7f3457b2b03b8673b1e8d),
# signed by 41587F7DB8C774BCCF131416762F67A0B2C39DE4 on 2026-11-21. These Size/SHA256 pairs
# come from its authenticated main/binary-<arch>/Packages.xz indices.
ARCHIVE = "https://snapshot.debian.org/archive/debian/20261122T000000Z/pool/main/t/tini"
PACKAGES = {
    "amd64":   (280384, "a443b12107331f67836a64cb6efe1dd92d2765e15568eb4567dccb409a8cd2a0"),
    "arm64":   (233960, "442405a197deb2471fc881ef3ee66c399dab2a766280e9b935197f1d18d8d6e8"),
    "armhf":   (199080, "69b9aa9cad6e1b476ca5a5018cc0921647044359b350b6d86f7bd23d96ee7539"),
    "ppc64el": (322848, "15209384fc8bbec4d72aa0ed5f29e3d1744ab82ea2dbe59b7fd9c397b5477ce5"),
    "riscv64": (256336, "473d435773805f6c341e145ffb647a22e7ffd413ae07430064a2b7f1fd45dffb"),
    "s390x":   (267064, "eb3d795cc8f9500702041bfc3bd9fff749e378911fe468d1d575bbe5ccddac53"),
}
ARCHITECTURES = {
    ("amd64", ""): "amd64", ("arm64", "v8"): "arm64", ("arm64", ""): "arm64",
    ("arm", "v7"): "armhf", ("ppc64le", ""): "ppc64el", ("riscv64", ""): "riscv64",
    ("s390x", ""): "s390x",
}
OCI = "application/vnd.oci.image."
INDEX = OCI + "index.v1+json"
MANIFEST = OCI + "manifest.v1+json"


def download_package(architecture):
    size, expected = PACKAGES[architecture]
    url = f"{ARCHIVE}/tini_{PACKAGE_VERSION}_{architecture}.deb"
    with urlopen(url, timeout=60) as response:
        package = response.read(size + 1)
    if len(package) != size or hashlib.sha256(package).hexdigest() != expected:
        raise ValueError(f"Tini package size or SHA-256 mismatch: {url}")
    return package


def deb_archives(package):
    # A Debian binary package is an ar archive with 60-byte ASCII member headers.
    stream = io.BytesIO(package)
    if stream.read(8) != b"!<arch>\n":
        raise ValueError("invalid Debian archive")
    members = {}
    while True:
        header = stream.read(60)
        if not header:
            break
        if len(header) != 60 or header[58:] != b"`\n":
            raise ValueError("invalid ar member header")
        name = header[:16].decode("ascii").rstrip(" /")
        size = int(header[48:58])
        content = stream.read(size)
        if size < 0 or len(content) != size or name in members:
            raise ValueError(f"invalid ar member: {name}")
        members[name] = content
        if size % 2 and stream.read(1) != b"\n":
            raise ValueError("invalid ar padding")
    if members.get("debian-binary") != b"2.0\n" or not {"control.tar.xz", "data.tar.xz"} <= members.keys():
        raise ValueError("unsupported Tini .deb format")
    return members


def regular_file(archive, name):
    member = archive.getmember("./" + name)
    if not member.isfile():
        raise ValueError(f"expected a regular file in Tini .deb: {name}")
    return archive.extractfile(member).read()


def slim_files(control, checksums, data_tar, status):
    """Install this script-free .deb's payload and record it in the base's dpkg database."""
    if not status.strip() or b"Package: tini" in status.splitlines():
        raise ValueError("expected an initialized slim dpkg database without Tini")
    files = []
    owned = []
    for member in data_tar:
        if member.isdir() and member.name == ".":
            owned.append("/.")
            continue
        if not member.name.startswith("./usr/") and member.name != "./usr":
            raise ValueError(f"unexpected Tini package path: {member.name}")
        name = member.name[2:]
        owned.append("/" + name)
        if member.isfile():
            files.append((name, data_tar.extractfile(member).read(), member.mode))
        elif not member.isdir():
            raise ValueError(f"unsupported Tini package entry: {name}")
    # dpkg owns the full file list (including shared directories), but the layer must
    # leave permissions and ownership of existing base directories untouched.
    record = control.rstrip(b"\n") + b"\nStatus: install ok installed\n"
    files.extend([
        ("var/lib/dpkg/status", status.rstrip(b"\n") + b"\n\n" + record + b"\n", 0o644),
        ("var/lib/dpkg/info/tini.list", ("\n".join(owned) + "\n").encode(), 0o644),
        ("var/lib/dpkg/info/tini.md5sums", checksums, 0o644),
    ])
    return files


def tini_layer(package, architecture, status=None):
    members = deb_archives(package)
    with tarfile.open(fileobj=io.BytesIO(members["control.tar.xz"]), mode="r:xz") as control_tar:
        control = regular_file(control_tar, "control")
        if status is not None:
            if set(control_tar.getnames()) != {".", "./control", "./md5sums"}:
                raise ValueError("expected a script-free Tini package with control and md5sums only")
            checksums = regular_file(control_tar, "md5sums")
    fields = control.decode("utf-8").splitlines()
    for required in ("Package: tini", f"Version: {PACKAGE_VERSION}", f"Architecture: {architecture}"):
        if required not in fields:
            raise ValueError(f"Tini package control is missing {required!r}")
    with tarfile.open(fileobj=io.BytesIO(members["data.tar.xz"]), mode="r:xz") as data_tar:
        if status is not None:
            files = slim_files(control, checksums, data_tar, status)
        else:
            files = [
                ("usr/bin/tini", regular_file(data_tar, "usr/bin/tini-static"), 0o755),
                ("usr/share/doc/tini/copyright", regular_file(data_tar, "usr/share/doc/tini/copyright"), 0o644),
                ("var/lib/dpkg/status.d/tini", control.rstrip(b"\n") + b"\nStatus: install ok installed\n", 0o644),
            ]

    tar_bytes = io.BytesIO()
    with tarfile.open(fileobj=tar_bytes, mode="w", format=tarfile.USTAR_FORMAT) as layer:
        for name, content, mode in files:
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(content), mode
            layer.addfile(info, io.BytesIO(content))

    raw = tar_bytes.getvalue()
    compressed = io.BytesIO()
    # GzipFile omits filenames and uses a fixed OS byte on all supported Python versions.
    with gzip.GzipFile(filename="", mode="wb", fileobj=compressed, mtime=0, compresslevel=9) as output:
        output.write(raw)
    return compressed.getvalue(), "sha256:" + hashlib.sha256(raw).hexdigest()


def json_bytes(document):
    return json.dumps(document, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def read_document(blobs, descriptor):
    key = digest(descriptor["digest"])
    data = (blobs / key.split(":")[1]).read_bytes()
    if "sha256:" + hashlib.sha256(data).hexdigest() != key or len(data) != descriptor["size"]:
        raise ValueError(f"corrupt OCI blob: {key}")
    return json.loads(data)


def write_blob(blobs, data, descriptor):
    checksum = hashlib.sha256(data).hexdigest()
    (blobs / checksum).write_bytes(data)
    rewritten = {k: v for k, v in descriptor.items() if k not in ("urls", "data")}
    return {**rewritten, "size": len(data), "digest": "sha256:" + checksum}


def extra_slim_descriptor(descriptor):
    platform = descriptor.get("platform", {})
    if descriptor["mediaType"] != MANIFEST:
        return False
    if platform == {"os": "unknown", "architecture": "unknown"}:
        return descriptor.get("annotations", {}).get("vnd.docker.reference.type") == "attestation-manifest"
    return platform.get("os") == "linux" and (platform.get("architecture"), platform.get("variant", "")) in {
        ("386", ""), ("arm", "v5"),
    }


def build_image(source, upstream_index, directory, *, slim=False, tag=None):
    """Create a complete derived OCI layout inside the caller's empty directory."""
    upstream_index = digest(upstream_index)
    directory = Path(directory).resolve()
    directory.mkdir(parents=True, exist_ok=True)
    if any(directory.iterdir()):
        raise ValueError(f"expected an empty OCI build directory: {directory}")
    local = "ocidir://" + str(directory)
    subprocess.run(["regctl", "image", "copy", f"{source}@{upstream_index}", local + ":upstream"], check=True)

    blobs = directory / "blobs" / "sha256"
    layout = json.loads((directory / "index.json").read_bytes())
    roots = [d for d in layout["manifests"] if d["digest"] == upstream_index and d["mediaType"] == INDEX]
    if len(roots) != 1:
        raise ValueError(f"regctl did not copy the requested OCI index {upstream_index}")
    index = read_document(blobs, roots[0])
    children = []
    seen = set()
    for descriptor in index["manifests"]:
        if slim and extra_slim_descriptor(descriptor):
            continue
        platform = descriptor.get("platform", {})
        arch = ARCHITECTURES.get((platform.get("architecture"), platform.get("variant", "")))
        if (descriptor["mediaType"] != MANIFEST or platform.get("os") != "linux"
                or not arch or arch in seen):
            raise ValueError(f"unsupported or duplicate Tini image platform: {platform}")
        seen.add(arch)
        manifest = read_document(blobs, descriptor)
        config = read_document(blobs, manifest["config"])
        if (config["os"], config["architecture"]) != (platform["os"], platform["architecture"]):
            raise ValueError(f"platform does not match OCI config: {platform}")

        # Read the effective status from the entire pinned base, including any whiteouts.
        status = subprocess.check_output([
            "regctl", "image", "get-file", f"{local}@{descriptor['digest']}", "/var/lib/dpkg/status",
        ]) if slim else None
        compressed, diff_id = tini_layer(download_package(arch), arch, status)
        manifest["layers"].append(write_blob(blobs, compressed, {"mediaType": OCI + "layer.v1.tar+gzip"}))
        config["rootfs"]["diff_ids"].append(diff_id)
        config["config"] = {**(config.get("config") or {}), "Entrypoint": ["/usr/bin/tini", "--"]}
        if "history" in config:
            suffix = "" if slim else " (static)"
            config["history"].append({"created_by": f"Install Debian tini {PACKAGE_VERSION}{suffix}"})
        manifest["config"] = write_blob(blobs, json_bytes(config), manifest["config"])
        if slim:
            descriptor = {**descriptor, "annotations": {
                "org.opencontainers.image.base.name": "docker.io/library/debian:13-slim",
                "org.opencontainers.image.base.digest": descriptor["digest"],
                "org.opencontainers.image.source": "https://github.com/nethost/debian",
                "org.opencontainers.image.version": "13-slim",
            }}
        children.append(write_blob(blobs, json_bytes(manifest), descriptor))

    if seen != set(PACKAGES):
        raise ValueError(f"missing Tini platforms: {sorted(set(PACKAGES) - seen)}")
    if slim:
        toolchains = build_toolchain_layers(directory, children)
        complete = []
        for child in children:
            layer, diff_id = toolchains[child["digest"]]
            manifest = read_document(blobs, child)
            config = read_document(blobs, manifest["config"])
            manifest["layers"].append(layer)
            config["rootfs"]["diff_ids"].append(diff_id)
            if "history" in config:
                config["history"].append({"created_by": "Install Debian build-essential 12.12 (GCC, G++, Make)"})
            manifest["config"] = write_blob(blobs, json_bytes(config), manifest["config"])
            complete.append(write_blob(blobs, json_bytes(manifest), child))
        children = complete
    index["manifests"] = children
    derived = write_blob(blobs, json_bytes(index), {"mediaType": INDEX})
    tag = tag or ("13-slim" if slim else "13")
    layout["manifests"] = [{**derived, "annotations": {"org.opencontainers.image.ref.name": tag}}]
    (directory / "index.json").write_bytes(json_bytes(layout))
    return local, derived["digest"]
