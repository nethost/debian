"""Validate the platform SBOMs produced by Syft and verified by Cosign."""

import base64
import json
import re
import subprocess


PREDICATE_TYPES = {
    "spdxjson": "https://spdx.dev/Document",
    "cyclonedx": "https://cyclonedx.org/bom",
}


def validate_sbom(kind, document):
    if not isinstance(document, dict):
        raise ValueError(f"{kind} SBOM must be a JSON object")

    if kind == "spdxjson":
        version = document.get("spdxVersion")
        if not isinstance(version, str) or not re.fullmatch(r"SPDX-2\.\d+", version):
            raise ValueError("expected an SPDX 2.x document")
        collection = "packages"
    elif kind == "cyclonedx":
        version = document.get("specVersion")
        if (
            document.get("bomFormat") != "CycloneDX"
            or not isinstance(version, str)
            or not re.fullmatch(r"1\.\d+", version)
        ):
            raise ValueError("expected a CycloneDX 1.x document")
        collection = "components"
    else:
        raise ValueError(f"unsupported SBOM type: {kind}")

    packages = document.get(collection)
    if not isinstance(packages, list) or not packages:
        raise ValueError(f"{kind} SBOM needs a nonempty {collection} list")
    for package in packages:
        name = package.get("name") if isinstance(package, dict) else None
        if not isinstance(name, str) or not name.strip():
            raise ValueError(f"{kind} SBOM contains an unnamed entry in {collection}")


def _check_envelope(envelope, kind, digest):
    if (
        not isinstance(envelope, dict)
        or envelope.get("payloadType") != "application/vnd.in-toto+json"
        or not isinstance(envelope.get("payload"), str)
    ):
        raise ValueError("expected an in-toto DSSE envelope")
    statement = json.loads(base64.b64decode(envelope["payload"], validate=True))
    if not isinstance(statement, dict) or statement.get("_type") not in (
        "https://in-toto.io/Statement/v0.1",
        "https://in-toto.io/Statement/v1",
    ):
        raise ValueError("expected an in-toto statement")
    if statement.get("predicateType") != PREDICATE_TYPES[kind]:
        raise ValueError(f"unexpected predicate type for {kind}")
    subjects = statement.get("subject")
    if not isinstance(subjects, list) or not any(
        isinstance(subject, dict)
        and isinstance(subject.get("digest"), dict)
        and subject["digest"].get("sha256") == digest
        for subject in subjects
    ):
        raise ValueError("attestation subject does not match the platform digest")
    validate_sbom(kind, statement.get("predicate"))


def verify_attestations(image, key):
    repository, separator, digest = image.rpartition("@sha256:")
    if not repository or not separator or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError(f"expected a platform image by sha256 digest: {image}")

    for kind in PREDICATE_TYPES:
        output = subprocess.run(
            ["cosign", "verify-attestation", "--key", key, "--type", kind, image],
            stdout=subprocess.PIPE, text=True, check=True,
        ).stdout
        # Cosign writes each verified DSSE envelope as a separate JSON value.
        # A digest can have both legacy string predicates and newer structured SBOMs.
        decoder = json.JSONDecoder()
        offset = 0
        failure = "Cosign returned no attestations"
        while offset < len(output):
            if output[offset].isspace():
                offset += 1
                continue
            envelope, offset = decoder.raw_decode(output, offset)
            try:
                _check_envelope(envelope, kind, digest)
            except ValueError as exc:
                failure = str(exc)
            else:
                break
        else:
            raise ValueError(f"{image}: no valid {kind} attestation: {failure}")
