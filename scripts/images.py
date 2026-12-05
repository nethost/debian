"""Sync distroless images by digest and verify the published platform SBOMs."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from attestations import validate_sbom, verify_attestations


INDEX_TYPES = {
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
}
IMAGE_TYPES = {
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
}
FORMATS = {"spdxjson": "spdx-json@2.3", "cyclonedx": "cyclonedx-json@1.6"}


def digest(value):
    if not isinstance(value, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", value):
        raise ValueError(f"invalid image digest: {value!r}")
    return value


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


def generate_reports(source, platforms, directory):
    reports = {}
    for child, platform in platforms.items():
        image = f"{source}@{child}"
        print(f"Scanning {image}" + (f" ({platform})" if platform else ""), flush=True)
        command = ["syft", "scan", f"registry:{image}"]
        if platform:
            command.extend(["--platform", platform])
        paths = {}
        for kind, output_format in FORMATS.items():
            path = directory / f"{child.split(':')[1]}.{kind}.json"
            paths[kind] = path
            command.extend(["-o", f"{output_format}={path}"])
        subprocess.run(command, check=True)
        for kind, path in paths.items():
            with path.open(encoding="utf-8") as stream:
                validate_sbom(kind, json.load(stream))
        reports[child] = paths
    return reports


def verify_image(repo, index, children, key):
    image = f"{repo}@{index}"
    subprocess.run(["cosign", "verify", "--key", key, image], check=True, stdout=subprocess.DEVNULL)
    for child in children:
        verify_attestations(f"{repo}@{child}", key)


def publish(version, destinations, source, signing_key, verify_key):
    index = resolve(f"{source}:latest")
    original = f"{source}@{index}"
    print(f"Verifying upstream signature for {original}", flush=True)
    # Cosign treats COSIGN_KEY as --key, which conflicts with keyless verification.
    upstream_env = os.environ.copy()
    upstream_env.pop("COSIGN_KEY", None)
    subprocess.run([
        "cosign", "verify", "--certificate-oidc-issuer", "https://accounts.google.com",
        "--certificate-identity", "keyless@distroless.iam.gserviceaccount.com", original,
    ], check=True, stdout=subprocess.DEVNULL, env=upstream_env)
    platforms = platform_manifests(original)

    with tempfile.TemporaryDirectory(prefix="debian-sbom-") as directory:
        reports = generate_reports(source, platforms, Path(directory))
        for repo in destinations:
            image = f"{repo}@{index}"
            print(f"Copying and signing {image}", flush=True)
            subprocess.run(["regctl", "image", "copy", original, image], check=True)
            check_digest(image, index)
            signing_args = ["--yes", "--key", signing_key]
            signing_env = None
            if repo.startswith("registry.cn-shanghai.aliyuncs.com/"):
                # Shanghai ACR rejects the empty OCI config used by Cosign 3 bundles.
                signing_args.extend(["--new-bundle-format=false", "--use-signing-config=false"])
                signing_env = {**os.environ, "COSIGN_DOCKER_MEDIA_TYPES": "1"}
            subprocess.run(["cosign", "sign", *signing_args, image], check=True, env=signing_env)
            for child, paths in reports.items():
                for kind, path in paths.items():
                    subprocess.run([
                        "cosign", "attest", *signing_args,
                        "--predicate", str(path), "--type", kind, f"{repo}@{child}",
                    ], check=True, env=signing_env)
            verify_image(repo, index, platforms, verify_key)

    for repo in destinations:
        tag = f"{repo}:{version}"
        print(f"Publishing {tag} at {index}", flush=True)
        subprocess.run(["regctl", "image", "copy", f"{repo}@{index}", tag], check=True)
    for repo in destinations:
        check_digest(f"{repo}:{version}", index)


def verify(version, destinations, key):
    expected = resolve(f"{destinations[0]}:{version}")
    for repo in destinations[1:]:
        check_digest(f"{repo}:{version}", expected)
    for repo in destinations:
        tag = f"{repo}:{version}"
        image = f"{repo}@{expected}"
        print(f"Verifying {tag} at {expected}", flush=True)
        verify_image(repo, expected, platform_manifests(image), key)
    for repo in destinations:
        check_digest(f"{repo}:{version}", expected)


def setting(name):
    value = os.environ.get(name, "").strip()
    if not value:
        raise ValueError(f"{name} must be set and nonempty")
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("process", "verify"))
    action = parser.parse_args().action
    versions = setting("VERSIONS").split()
    destinations = setting("DST_REGISTRIES").split()
    key = os.environ.get("VERIFY_KEY", "").strip() or "keys/debian-13.pub"
    for version in versions:
        if action == "process":
            publish(version, destinations, setting("SRC_PREFIX") + version, setting("COSIGN_KEY"), key)
        else:
            verify(version, destinations, key)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"image operation failed: {error}")
