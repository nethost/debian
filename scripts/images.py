"""Publish Debian 13 with Tini as the default entrypoint and verify the platform SBOMs."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from attestations import validate_runtime, validate_sbom, validate_slim_tools, validate_tini, verify_attestations
from release_state import digest, read_release, recorded_digest, release_lock, state_directory, write_release
from tini_image import build_image


RUNTIMES = {"13": "static", "13-base": "base"}
PUBLISH_TAGS = set(RUNTIMES) | {"13-slim"}
SLIM_REPOSITORY = "docker.io/library/debian"
# Docker Official Images, debian:trixie-20261123-slim (13.8).
SLIM_UPSTREAM = "sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0"

INDEX_TYPES = {
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
}
IMAGE_TYPES = {
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
}
FORMATS = {"spdxjson": "spdx-json@2.3", "cyclonedx": "cyclonedx-json@1.6"}


def resolve(image):
    output = subprocess.check_output(["regctl", "image", "digest", image], text=True)
    return digest(output.strip())


def check_digest(image, expected):
    actual = resolve(image)
    if actual != expected:
        raise ValueError(f"{image} resolves to {actual}, expected {expected}")


def platform_manifests(image):
    raw = subprocess.check_output(["regctl", "manifest", "get", "--format", "raw-body", image])
    manifest = json.loads(raw)
    if not isinstance(manifest, dict) or manifest.get("schemaVersion") != 2:
        raise ValueError(f"{image}: invalid image manifest")
    if manifest.get("mediaType") in IMAGE_TYPES:
        return {digest(image.rsplit("@", 1)[1]): None}
    if manifest.get("mediaType") not in INDEX_TYPES or not manifest.get("manifests"):
        raise ValueError(f"{image}: expected a nonempty image index")

    platforms = {}
    for descriptor in manifest["manifests"]:
        if not isinstance(descriptor, dict) or descriptor.get("mediaType") not in IMAGE_TYPES:
            raise ValueError(f"{image}: unsupported manifest descriptor: {descriptor!r}")
        child = digest(descriptor.get("digest"))
        platform = descriptor.get("platform")
        if not isinstance(platform, dict):
            raise ValueError(f"{image}: missing platform for {child}")
        parts = [platform.get("os"), platform.get("architecture")]
        if platform.get("variant"):
            parts.append(platform["variant"])
        if any(not isinstance(part, str) or not part or part == "unknown" for part in parts):
            raise ValueError(f"{image}: invalid platform for {child}: {platform!r}")
        platforms[child] = "/".join(parts)
    return platforms


def generate_reports(source, platforms, directory, *, slim=False, runtime=None):
    reports = {}
    for child, platform in platforms.items():
        image = f"{source}@{child}"
        print(f"Scanning {image}" + (f" ({platform})" if platform else ""), flush=True)
        archive = directory / "platform.tar"
        subprocess.run(["regctl", "image", "export", image, str(archive)], check=True)
        command = ["syft", "scan", f"oci-archive:{archive}", "--source-name", "nethost/debian",
                   "--source-version", child]
        if platform:
            command.extend(["--platform", platform])
        paths = {}
        for kind, output_format in FORMATS.items():
            path = directory / f"{child.split(':')[1]}.{kind}.json"
            paths[kind] = path
            command.extend(["-o", f"{output_format}={path}"])
        subprocess.run(command, check=True)
        archive.unlink()
        for kind, path in paths.items():
            document = json.loads(path.read_bytes())
            validate_sbom(kind, document)
            validate_tini(kind, document, platform)
            if slim:
                validate_slim_tools(kind, document, platform)
            if runtime is not None:
                validate_runtime(kind, document, platform, runtime)
        reports[child] = paths
    return reports


def verify_image(repo, index, children, key, reports=None, *, require_tini=True, slim=False, runtime=None):
    image = f"{repo}@{index}"
    subprocess.run(["cosign", "verify", "--key", key, image], check=True, stdout=subprocess.DEVNULL)
    for child, platform in children.items():
        verify_attestations(f"{repo}@{child}", key, reports[child] if reports is not None else None,
                            require_tini=require_tini, platform=platform, slim=slim, runtime=runtime)


def verify_upstream(original):
    print(f"Verifying upstream signature for {original}", flush=True)
    # Cosign treats COSIGN_KEY as --key, which conflicts with keyless verification.
    upstream_env = os.environ.copy()
    upstream_env.pop("COSIGN_KEY", None)
    subprocess.run([
        "cosign", "verify", "--certificate-oidc-issuer", "https://accounts.google.com",
        "--certificate-identity", "keyless@distroless.iam.gserviceaccount.com", original,
    ], check=True, stdout=subprocess.DEVNULL, env=upstream_env)


def publish(version, destinations, source, index, signing_key, verify_key, signing_env, lock_fd):
    original = f"{source}@{index}"
    platforms = platform_manifests(original)
    with tempfile.TemporaryDirectory(prefix="debian-sbom-") as directory:
        reports = generate_reports(source, platforms, Path(directory), slim=version == "13-slim",
                                   runtime=RUNTIMES.get(version))

        def stage(repo):
            image = f"{repo}@{index}"
            print(f"Copying and signing {image}", flush=True)
            # An in-flight registry writer must retain the lock if its parent is interrupted.
            subprocess.run(["regctl", "image", "copy", original, image], check=True, pass_fds=(lock_fd,))
            check_digest(image, index)
            signing_args = ["--yes", "--key", signing_key]
            env = signing_env
            if repo.startswith("registry.cn-shanghai.aliyuncs.com/"):
                # Shanghai ACR rejects the empty OCI config used by Cosign 3 bundles.
                signing_args.extend(["--new-bundle-format=false", "--use-signing-config=false"])
                env = {**signing_env, "COSIGN_DOCKER_MEDIA_TYPES": "1"}
            subprocess.run(["cosign", "sign", *signing_args, image], check=True,
                           env=env, pass_fds=(lock_fd,))
            for child, paths in reports.items():
                for kind, path in paths.items():
                    subprocess.run([
                        "cosign", "attest", *signing_args,
                        "--predicate", str(path), "--type", kind, f"{repo}@{child}",
                    ], check=True, env=env, pass_fds=(lock_fd,))
            verify_image(repo, index, platforms, verify_key, reports, slim=version == "13-slim",
                         runtime=RUNTIMES.get(version))

        # Each registry gets a single writer for its signature/referrers. Join every
        # staged verification before publishing a version tag in any registry.
        with ThreadPoolExecutor(max_workers=min(4, len(destinations))) as workers:
            list(workers.map(stage, destinations))

    for repo in destinations:
        tag = f"{repo}:{version}"
        print(f"Publishing {tag} at {index}", flush=True)
        subprocess.run(["regctl", "image", "copy", f"{repo}@{index}", tag], check=True,
                       pass_fds=(lock_fd,))
    for repo in destinations:
        check_digest(f"{repo}:{version}", index)


def verify(version, destinations, key, pin, directory, source=None):
    path = directory / f"debian-{version}.json"
    record = read_release(path)
    recorded = record["digest"] if record is not None else None
    if source and record and record["source"] != source and (pin is None or pin == recorded):
        raise ValueError(f"{path} records {record['source']}, expected {source} for :{version}")
    expected = pin or recorded
    if not expected:
        expected = resolve(f"{destinations[0]}:{version}")
        print(f"No release digest recorded; checking mirror agreement at {expected}", flush=True)
    for repo in destinations:
        check_digest(f"{repo}:{version}", expected)

    def check_repo(repo):
        tag = f"{repo}:{version}"
        image = f"{repo}@{expected}"
        print(f"Verifying {tag} at {expected}", flush=True)
        verify_image(repo, expected, platform_manifests(image), key, require_tini=version in PUBLISH_TAGS,
                     slim=version == "13-slim", runtime=RUNTIMES.get(version))

    with ThreadPoolExecutor(max_workers=min(4, len(destinations))) as workers:
        list(workers.map(check_repo, destinations))
    for repo in destinations:
        check_digest(f"{repo}:{version}", expected)
    if pin is None and recorded_digest(path) != recorded:
        raise ValueError(f"release digest changed during verification: {path}")


def setting(name):
    value = os.environ.get(name, "").strip()
    if not value:
        raise ValueError(f"{name} must be set and nonempty")
    return value


def release_source(version):
    if version == "13-slim":
        return SLIM_REPOSITORY
    static = os.environ.get("SRC_PREFIX", "gcr.io/distroless/static-debian").strip()
    base = os.environ.get("BASE_SRC_PREFIX", "gcr.io/distroless/base-nossl-debian").strip()
    if not static or not base or static == base:
        raise ValueError("static and base runtimes require distinct upstream repositories")
    return (static if version == "13" else base) + "13"


def release(version, destinations, source, signing_key, verify_key, signing_env, expected, directory, *, prepare_only=False):
    with release_lock(directory, version) as lock_fd:
        path = directory / f"debian-{version}.json"
        record = read_release(path)
        targets = sorted(destinations)
        if record and record["source"] != source and expected == record["digest"]:
            raise ValueError(f"{expected} was recorded for {record['source']}, not the source of :{version}")
        pending = record is not None and record["status"] == "pending"
        if pending:
            if record["source"] != source or record["destinations"] != targets:
                raise ValueError(f"resume pending release {record['digest']} with the source and destinations in {path}")
            if "upstream_digest" not in record:
                raise ValueError("finish the pending mirror-only release with the previous publisher before upgrading")
            if expected is not None and record["digest"] != expected:
                raise ValueError(f"pending release is {record['digest']}, requested {expected}")

        # EXPECTED_DIGEST always identifies the finished product. Only a recorded
        # retry may select an older upstream; a fresh release must use current input.
        retry = pending or (record and expected == record["digest"] and record["source"] == source
                            and "upstream_digest" in record)
        slim = version == "13-slim"
        if slim:
            upstream = record["upstream_digest"] if retry else SLIM_UPSTREAM
            check_digest(f"{source}@{upstream}", upstream)
        else:
            upstream = record["upstream_digest"] if retry else resolve(f"{source}:latest")
            verify_upstream(f"{source}@{upstream}")
        pin = record["digest"] if retry else expected
        images = directory / "images"
        images.mkdir(exist_ok=True)
        if retry and (images / pin[7:]).is_dir():
            index = pin
        else:
            with tempfile.TemporaryDirectory(prefix="build-", dir=images) as temporary:
                layout = Path(temporary) / "image"
                _, index = build_image(source, upstream, layout, slim=slim, tag=version)
                if pin is not None and index != pin:
                    raise ValueError(f"built index {index} does not match requested release {pin}")
                destination = images / index[7:]
                if not destination.exists():
                    layout.rename(destination)

        local = "ocidir://" + str((images / index[7:]).resolve())
        check_digest(f"{local}@{index}", index)
        candidate = dict(status="pending", source=source, destinations=targets,
                         upstream_digest=upstream, digest=index)
        if prepare_only and record == {**candidate, "status": "published"}:
            print(f"Debian {version}: already published at {index}", flush=True)
            return
        write_release(path, candidate)
        print(f"Debian {version}: upstream {upstream}, release {index} recorded in {path}", flush=True)
        if prepare_only:
            return
        publish(version, destinations, local, index, signing_key, verify_key, signing_env, lock_fd)
        write_release(path, {**candidate, "status": "published"})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "process", "verify"))
    action = parser.parse_args().action
    versions = list(dict.fromkeys(setting("VERSIONS").split()))
    destinations = list(dict.fromkeys(setting("DST_REGISTRIES").split()))
    if action in {"prepare", "process"} and not set(versions) <= PUBLISH_TAGS:
        raise ValueError("only 13, 13-base and 13-slim may be published")
    if not all(v in PUBLISH_TAGS or re.fullmatch(r"[1-9][0-9]*", v) for v in versions):
        raise ValueError("VERSIONS must contain explicit Debian version numbers")
    expected = os.environ.get("EXPECTED_DIGEST", "").strip() or None
    if expected is not None:
        digest(expected)
        if len(versions) != 1:
            raise ValueError("EXPECTED_DIGEST applies to a single version")
    password = os.environ.pop("COSIGN_PASSWORD", None)
    # GNU Make can also forward command-line variable assignments in these variables.
    for name in ("MAKEFLAGS", "MAKEOVERRIDES", "MFLAGS", "GNUMAKEFLAGS"):
        os.environ.pop(name, None)
    key = os.environ.get("VERIFY_KEY", "").strip() or "keys/debian-13.pub"
    directory = state_directory()
    for version in versions:
        source = release_source(version) if version in PUBLISH_TAGS else None
        if action in {"prepare", "process"}:
            signing_env = os.environ.copy()
            if password is not None:
                signing_env["COSIGN_PASSWORD"] = password
            signing_key = setting("COSIGN_KEY") if action == "process" else None
            release(version, destinations, source, signing_key, key, signing_env,
                    expected, directory, prepare_only=action == "prepare")
        else:
            verify(version, destinations, key, expected, directory, source)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"image operation failed: {error}")
