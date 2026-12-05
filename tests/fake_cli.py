#!/usr/bin/env python3
"""Offline registry, scanner, and signer used by the Makefile integration tests."""

import base64
import hashlib
import json
import os
from pathlib import Path
import sys
import time


def digest(value):
    return "sha256:" + hashlib.sha256(value.encode()).hexdigest()


UPSTREAM = digest("upstream image index")
NEXT_UPSTREAM = digest("next upstream image index")
INDEX = digest("tini " + UPSTREAM)
PLATFORMS = {"amd64": digest("amd64 manifest"), "arm64": digest("arm64 manifest")}
PREDICATE_TYPES = {
    "spdxjson": "https://spdx.dev/Document",
    "cyclonedx": "https://cyclonedx.org/bom",
}


NEXT_INDEX = digest("tini " + NEXT_UPSTREAM)
SOURCE = "gcr.io/distroless/static-debian"
BASE_SOURCE = "gcr.io/distroless/base-nossl-debian"
BASE_UPSTREAM = digest("base-nossl image index")
BASE_INDEX = digest("tini " + BASE_UPSTREAM)
IMAGE_TYPE = "application/vnd.oci.image.manifest.v1+json"


def platform_digests(index):
    if index == INDEX:
        return PLATFORMS
    return {arch: digest(f"{index} {arch}") for arch in PLATFORMS}


def state_path(registry, kind, *names):
    if kind == "manifest" and names[0].startswith("ocidir://"):
        directory, child = names[0][len("ocidir://"):].rsplit("@", 1)
        return Path(directory) / child.split(":")[1]
    key = hashlib.sha256(" ".join(names).encode()).hexdigest()
    return registry / f"{kind}-{key}"


def tag_path(registry, tag):
    return state_path(registry, "tag", tag)


def predicate_path(registry, image, kind, key="debian-13"):
    return state_path(registry, "attestations", image, kind, key)


def save_manifest(registry, repo, index):
    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [
            {"mediaType": IMAGE_TYPE, "digest": child, "size": 1000,
             "platform": {"os": "linux", "architecture": arch}}
            for arch, child in platform_digests(index).items()
        ],
    }
    state_path(registry, "manifest", f"{repo}@{index}").write_text(json.dumps(manifest))
    for child in platform_digests(index).values():
        state_path(registry, "manifest", f"{repo}@{child}").write_text(json.dumps({
            "schemaVersion": 2, "mediaType": IMAGE_TYPE,
        }))


def build_image(source, upstream_index, directory, *, slim=False, tag=None):
    """Test double for OCI assembly, which has its own byte-level regression tests."""
    if os.environ.get("FORBID_FIXTURE_BUILD"):
        raise AssertionError("retry rebuilt the saved release")
    directory.mkdir()
    image = "ocidir://" + str(directory)
    index = digest(("debian-slim tini " if slim else "tini ") + upstream_index)
    registry = Path(os.environ["FAKE_REGISTRY_DIR"])
    save_manifest(registry, image, index)
    for child in platform_digests(index).values():
        if source == BASE_SOURCE + "13" or slim:
            state_path(registry, "glibc", child).touch()
        if slim:
            state_path(registry, "slim", child).touch()
    return image, index


def sbom(kind, repo, child, arch):
    distro_purl = f"pkg:deb/debian/base-files@13?arch={arch}&distro=debian-13"
    purl = f"pkg:deb/debian/tini@0.19.0-3%2Bb8?arch={arch}&distro=debian-13"
    if kind == "spdxjson":
        return {
            "spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "dataLicense": "CC0-1.0",
            "name": repo, "documentNamespace": f"https://example.invalid/sbom/{child}",
            "creationInfo": {"creators": ["Tool: syft"], "created": "2026-01-01T00:00:00Z"},
            "packages": [
                {"SPDXID": "SPDXRef-base-files", "name": "base-files", "versionInfo": "13",
                 "downloadLocation": "NOASSERTION", "externalRefs": [{
                     "referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": distro_purl}]},
                {"SPDXID": "SPDXRef-tini", "name": "tini", "versionInfo": "0.19.0-3+b8",
                 "downloadLocation": "NOASSERTION", "externalRefs": [{
                     "referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": purl}]},
                {"SPDXID": "SPDXRef-Image", "name": repo, "versionInfo": child,
                 "downloadLocation": "NOASSERTION", "primaryPackagePurpose": "CONTAINER"},
            ],
            "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                               "relatedSpdxElement": "SPDXRef-Image"}],
        }
    if kind == "cyclonedx":
        return {
            "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": {"type": "container", "name": repo, "version": child}},
            "components": [{"type": "library", "name": "base-files", "version": "13", "purl": distro_purl},
                           {"type": "library", "name": "tini", "version": "0.19.0-3+b8", "purl": purl}],
        }
    raise ValueError(f"unknown SBOM format: {kind}")


def seed_release(registry, repo, index=INDEX):
    """Pre-existing signed release for standalone verification tests."""
    save_manifest(registry, repo, index)
    state_path(registry, "signature", f"{repo}@{index}", "debian-13").touch()
    for arch, child in platform_digests(index).items():
        for kind in PREDICATE_TYPES:
            path = predicate_path(registry, f"{repo}@{child}", kind)
            path.write_text(json.dumps(sbom(kind, SOURCE + "13", child, arch)) + "\n")
    tag_path(registry, repo + ":13").write_text(index)


def envelope(kind, image, predicate, defect):
    repo, subject_digest = image.rsplit("@", 1)
    statement = {
        "_type": "https://in-toto.io/Statement/v0.1",
        "subject": [{"name": repo, "digest": {"sha256": subject_digest[7:]}}],
        "predicateType": PREDICATE_TYPES[kind],
        "predicate": predicate,
    }
    if defect == "wrong-subject":
        statement["subject"][0]["digest"]["sha256"] = digest("other image")[7:]
    elif defect == "wrong-type":
        statement["predicateType"] = "https://example.invalid/other"
    elif defect == "string-predicate":
        statement["predicate"] = json.dumps(predicate)
    elif defect == "empty-inventory":
        statement["predicate"] = dict(predicate)
        statement["predicate"]["packages" if kind == "spdxjson" else "components"] = []
    return {
        "payloadType": "application/vnd.in-toto+json",
        "payload": base64.b64encode(json.dumps(statement).encode()).decode(),
        "signatures": [{"sig": "c2lnbmF0dXJl"}],
    }


def run():
    tool = Path(sys.argv[0]).name
    args = sys.argv[1:]
    sandbox = Path(os.environ["FAKE_CLI_DIR"])
    registry = Path(os.environ["FAKE_REGISTRY_DIR"])
    with (sandbox / "calls.jsonl").open("a") as log:
        entry = {
            "tool": tool,
            "args": args,
            "password_inherited": os.environ.get("COSIGN_PASSWORD") == "test-passphrase",
            "password_in_make_flags": any(
                "test-passphrase" in os.environ.get(flag, "")
                for flag in ("MAKEFLAGS", "MAKEOVERRIDES", "MFLAGS", "GNUMAKEFLAGS")
            ),
            "docker_media_types": os.environ.get("COSIGN_DOCKER_MEDIA_TYPES"),
        }
        print(json.dumps(entry), file=log)

    def fail_if(operation):
        matches_image = args[-1].startswith(os.environ.get("FAKE_FAILURE_IMAGE", ""))
        if matches_image and os.environ.get("FAKE_FAILURE") == operation:
            sys.exit(f"simulated {operation} failure")

    def pause_if(operation):
        resume = sandbox / "resume"
        if operation != os.environ.get("FAKE_PAUSE_ACTION") or resume.exists():
            return
        (sandbox / "publisher-pid").write_text(str(os.getppid()))
        (sandbox / "writer-ready").touch()
        deadline = time.monotonic() + 20
        while not resume.exists():
            if time.monotonic() > deadline:
                sys.exit(f"timed out waiting for the test to resume {operation}")
            time.sleep(0.02)

    def option(flag):
        return args[args.index(flag) + 1]

    image = args[-1]
    if tool == "regctl":
        if args[:2] == ["image", "digest"]:
            if "@" in image:
                if not state_path(registry, "manifest", image).exists():
                    sys.exit(f"image not found: {image}")
                result = image.rsplit("@", 1)[1]
                if os.environ.get("FAKE_WRONG_COPY") == "1" and not image.startswith((SOURCE, "ocidir://")):
                    result = digest("unexpected payload")
            else:
                result = tag_path(registry, image).read_text()
                if image == os.environ.get("FAKE_MOVING_TAG"):
                    tag_path(registry, image).write_text(NEXT_INDEX)
            print(result)
        elif args[:2] == ["image", "export"]:
            src, target = args[-2:]
            assert state_path(registry, "manifest", src).exists()
            Path(target).write_text(src)
        elif args[:2] == ["manifest", "get"]:
            print(state_path(registry, "manifest", image).read_text())
        elif args[:2] == ["image", "copy"]:
            fail_if("copy")
            src, dest = args[-2:]
            index = src.rsplit("@", 1)[1]
            if not state_path(registry, "manifest", src).exists():
                sys.exit(f"copy source missing: {src}")
            if "@" in dest:
                repo, destination_digest = dest.rsplit("@", 1)
                assert destination_digest == index
                save_manifest(registry, repo, index)
            else:
                fail_if("promote")
                pause_if("promote")
                tag_path(registry, dest).write_text(index)
        else:
            raise ValueError(args)
    elif tool == "syft":
        fail_if("scan")
        archive = next(arg for arg in args if arg.startswith("oci-archive:"))
        repo = option("--source-name")
        scanned_digest = option("--source-version")
        assert Path(archive[len("oci-archive:"):]).read_text().endswith("@" + scanned_digest)
        architecture = option("--platform").split("/")[1]
        for i, arg in enumerate(args):
            if arg in ("-o", "--output"):
                fmt, output = args[i + 1].split("=", 1)
                kind = {"spdx-json": "spdxjson", "cyclonedx-json": "cyclonedx"}[
                    fmt.split("@", 1)[0]
                ]
                report = sbom(kind, repo, scanned_digest, architecture)
                names = []
                if state_path(registry, "glibc", scanned_digest).exists():
                    names.append("libc6")
                if state_path(registry, "slim", scanned_digest).exists():
                    names.extend(("bash", "apt", "dpkg", "gcc", "g++", "make", "libc6-dev"))
                for name in names:
                    if os.environ.get("FAKE_OMIT_SLIM_TOOL") == f"{kind}:{name}":
                        continue
                    purl = f"pkg:deb/debian/{name}@1?arch={architecture}&distro=debian-13"
                    if kind == "spdxjson":
                        report["packages"].append({
                            "SPDXID": "SPDXRef-" + name.replace("+", "x"), "name": name, "versionInfo": "1",
                            "downloadLocation": "NOASSERTION", "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER",
                            "referenceType": "purl", "referenceLocator": purl}],
                        })
                    else:
                        report["components"].append({"name": name, "type": "library", "version": "1", "purl": purl})
                if os.environ.get("FAKE_OMIT_TINI") == kind:
                    field = "packages" if kind == "spdxjson" else "components"
                    report[field] = [item for item in report[field] if item["name"] != "tini"]
                Path(output).write_text(json.dumps(report))
    elif tool == "cosign":
        if args[0] == "verify":
            if "--certificate-identity" in args:
                # Cosign 3 treats COSIGN_KEY as an implicit --key, conflicting with keyless mode.
                if os.environ.get("COSIGN_KEY"):
                    sys.exit("COSIGN_KEY inherited during upstream keyless verification")
                fail_if("verify-source")
            else:
                fail_if("verify-signature")
                if not state_path(registry, "signature", image, Path(option("--key")).stem).exists():
                    sys.exit(f"signature missing: {image}")
        elif args[0] == "sign":
            fail_if("sign")
            pause_if("sign")
            assert state_path(registry, "manifest", image).exists()
            state_path(registry, "signature", image, Path(option("--key")).stem).touch()
        elif args[0] in ("attest", "verify-attestation"):
            kind = option("--type")
            saved = predicate_path(registry, image, kind, Path(option("--key")).stem)
            if args[0] == "attest":
                pause_if("attest")
                assert state_path(registry, "manifest", image).exists()
                if kind != os.environ.get("FAKE_DROP_ATTESTATION"):
                    with saved.open("a") as stream:
                        print(json.dumps(json.loads(Path(option("--predicate")).read_text())), file=stream)
            else:
                fail_if(f"verify-{kind}")
                defect = os.environ.get("FAKE_BAD_PAYLOAD", "").split(":", 1)
                issue = defect[1] if len(defect) == 2 and defect[0] == kind else ""
                for record in saved.read_text().splitlines():
                    print(json.dumps(envelope(kind, image, json.loads(record), issue)))
        else:
            raise ValueError(args)
    else:
        raise ValueError(tool)


if __name__ == "__main__":
    run()
