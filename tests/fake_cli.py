#!/usr/bin/env python3
"""Offline registry, scanner, and signer used by the Makefile integration tests."""

import base64
import hashlib
import json
import os
from pathlib import Path
import sys


def digest(value):
    return "sha256:" + hashlib.sha256(value.encode()).hexdigest()


INDEX = digest("image index")
PLATFORMS = {"amd64": digest("amd64 manifest"), "arm64": digest("arm64 manifest")}
PREDICATE_TYPES = {
    "spdxjson": "https://spdx.dev/Document",
    "cyclonedx": "https://cyclonedx.org/bom",
}


def predicate_path(sandbox, image, kind):
    key = hashlib.sha256(f"{image} {kind}".encode()).hexdigest()
    return sandbox / key


def sbom(kind, package="libc6"):
    if kind == "spdxjson":
        return {"spdxVersion": "SPDX-2.3", "packages": [{"name": package}]}
    if kind == "cyclonedx":
        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [{"type": "library", "name": package}],
        }
    raise ValueError(f"unknown SBOM format: {kind}")


def manifest():
    return {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": child,
                "size": 1000,
                "platform": {"os": "linux", "architecture": arch},
            }
            for arch, child in PLATFORMS.items()
        ],
    }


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
    with (sandbox / "calls.jsonl").open("a") as log:
        entry = {
            "tool": tool,
            "args": args,
            "password_inherited": os.environ.get("COSIGN_PASSWORD") == "test-passphrase",
            "docker_media_types": os.environ.get("COSIGN_DOCKER_MEDIA_TYPES"),
        }
        print(json.dumps(entry), file=log)

    def fail_if(operation):
        matches_image = args[-1].startswith(os.environ.get("FAKE_FAILURE_IMAGE", ""))
        if matches_image and os.environ.get("FAKE_FAILURE") == operation:
            sys.exit(f"simulated {operation} failure")

    def option(flag):
        return args[args.index(flag) + 1]

    image = args[-1]
    if tool == "regctl":
        if args[:2] == ["image", "digest"]:
            if "@" in image and os.environ.get("FAKE_WRONG_COPY") == "1":
                print(digest("unexpected payload"))
            elif image == os.environ.get("FAKE_MOVING_TAG"):
                marker = sandbox / "moving-tag-read"
                print(digest("new image") if marker.exists() else INDEX)
                marker.touch()
            else:
                print(image.rsplit("@", 1)[1] if "@" in image else INDEX)
        elif args[:2] == ["manifest", "get"]:
            print(json.dumps(manifest()))
        elif args[:2] == ["image", "copy"]:
            fail_if("copy")
        else:
            raise ValueError(args)
    elif tool == "syft":
        fail_if("scan")
        image = next(arg for arg in args if arg.startswith("registry:"))
        scanned_digest = image.rsplit("@", 1)[1]
        architecture = next(arch for arch, child in PLATFORMS.items() if child == scanned_digest)
        for i, arg in enumerate(args):
            if arg in ("-o", "--output"):
                fmt, output = args[i + 1].split("=", 1)
                kind = {"spdx-json": "spdxjson", "cyclonedx-json": "cyclonedx"}[
                    fmt.split("@", 1)[0]
                ]
                Path(output).write_text(json.dumps(sbom(kind, f"libc6:{architecture}")))
    elif tool == "cosign":
        if args[0] == "verify":
            if "--certificate-identity" in args:
                # Cosign 3 treats COSIGN_KEY as an implicit --key, conflicting with keyless mode.
                if os.environ.get("COSIGN_KEY"):
                    sys.exit("COSIGN_KEY inherited during upstream keyless verification")
                fail_if("verify-source")
            else:
                fail_if("verify-signature")
        elif args[0] == "sign":
            fail_if("sign")
        elif args[0] in ("attest", "verify-attestation"):
            kind = option("--type")
            saved = predicate_path(sandbox, image, kind)
            if args[0] == "attest":
                saved.write_bytes(Path(option("--predicate")).read_bytes())
            else:
                fail_if(f"verify-{kind}")
                body = json.loads(saved.read_text()) if saved.exists() else sbom(kind)
                defect = os.environ.get("FAKE_BAD_PAYLOAD", "").split(":", 1)
                issue = defect[1] if len(defect) == 2 and defect[0] == kind else ""
                print(json.dumps(envelope(kind, image, body, issue)))
        else:
            raise ValueError(args)
    else:
        raise ValueError(tool)


if __name__ == "__main__":
    run()
