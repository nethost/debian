"""Validate the platform SBOMs produced by Syft and verified by Cosign."""

import base64
from functools import lru_cache
import json
from pathlib import Path
import re
import subprocess
from urllib.parse import parse_qs, unquote

import fastjsonschema
from tini_image import ARCHITECTURES, PACKAGE_VERSION


PREDICATE_TYPES = {
    "spdxjson": "https://spdx.dev/Document",
    "cyclonedx": "https://cyclonedx.org/bom",
}
SCHEMAS = Path(__file__).with_name("schemas")
REPORT_FORMATS = {
    "spdxjson": ("spdx-2.3.schema.json", "spdxVersion", "SPDX-2.3", "packages"),
    "cyclonedx": ("bom-1.6.schema.json", "specVersion", "1.6", "components"),
}
CYCLONEDX_REFS = {
    "http://cyclonedx.org/schema/spdx.schema.json": "spdx.schema.json",
    "http://cyclonedx.org/schema/jsf-0.82.schema.json": "jsf-0.82.schema.json",
}
DEBIAN_ARCHITECTURES = {
    "/".join(part for part in ("linux", arch, variant) if part): debian_arch
    for (arch, variant), debian_arch in ARCHITECTURES.items()
}


def _local_reference(uri):
    if uri not in CYCLONEDX_REFS:
        raise ValueError(f"unknown schema reference: {uri}")
    return json.loads((SCHEMAS / CYCLONEDX_REFS[uri]).read_bytes())


@lru_cache(maxsize=2)
def _validator(filename):
    schema = json.loads((SCHEMAS / filename).read_bytes())
    return fastjsonschema.compile(
        schema, handlers={"http": _local_reference, "https": _local_reference}, use_default=False,
    )


def validate_sbom(kind, document):
    if kind not in REPORT_FORMATS:
        raise ValueError(f"unsupported SBOM type: {kind}")
    if not isinstance(document, dict):
        raise ValueError(f"{kind} SBOM must be a JSON object")
    filename, version_field, version, collection = REPORT_FORMATS[kind]
    if document.get(version_field) != version:
        raise ValueError(f"{kind} SBOM must declare {version_field} {version}")
    try:
        _validator(filename)(document)
    except fastjsonschema.JsonSchemaValueException as exc:
        raise ValueError(f"invalid {kind} SBOM: {exc.message}") from exc
    packages = document.get(collection)
    if not isinstance(packages, list) or not packages:
        raise ValueError(f"{kind} SBOM needs a nonempty {collection} list")
    for package in packages:
        name = package.get("name") if isinstance(package, dict) else None
        if not isinstance(name, str) or not name.strip():
            raise ValueError(f"{kind} SBOM contains an unnamed entry in {collection}")


def debian_package(kind, package, arches):
    if kind == "spdxjson":
        version = package.get("versionInfo")
        purls = [ref["referenceLocator"] for ref in package.get("externalRefs", [])
                 if ref["referenceCategory"] == "PACKAGE-MANAGER" and ref["referenceType"] == "purl"]
    else:
        version = package.get("version")
        purls = [package.get("purl", "")]
    if not version:
        return None
    for purl in purls:
        identity, _, query = purl.partition("?")
        if "#" in purl or unquote(identity) != f"pkg:deb/debian/{package['name']}@{version}":
            continue
        qualifiers = parse_qs(query, keep_blank_values=True)
        arch = qualifiers.get("arch", [])
        distro = qualifiers.get("distro", [])
        if (len(arch) == 1 and arch[0] in arches and len(distro) == 1
                and re.fullmatch(r"debian-13(?:\.[0-9]+)*", distro[0])):
            return version
    return None


def package_arches(platform):
    if platform is None:
        return DEBIAN_ARCHITECTURES.values()
    if platform not in DEBIAN_ARCHITECTURES:
        raise ValueError(f"unsupported Debian platform: {platform}")
    return (DEBIAN_ARCHITECTURES[platform],)


def validate_tini(kind, document, platform=None):
    arches = package_arches(platform)
    packages = document[REPORT_FORMATS[kind][3]]
    if not any(package["name"] == "tini" and debian_package(kind, package, arches) == PACKAGE_VERSION
               for package in packages):
        raise ValueError(f"{kind} lacks Debian 13 tini {PACKAGE_VERSION} for {platform or 'a supported platform'}")


def validate_slim_tools(kind, document, platform=None):
    missing = {"apt", "bash", "dpkg", "gcc", "g++", "make", "libc6-dev"}
    arches = package_arches(platform)
    for package in document[REPORT_FORMATS[kind][3]]:
        if package["name"] in missing and debian_package(kind, package, arches):
            missing.remove(package["name"])
    if missing:
        raise ValueError(f"{kind} lacks development packages: {', '.join(sorted(missing))}")


def validate_runtime(kind, document, platform, runtime):
    if runtime not in ("static", "base"):
        raise ValueError(f"unknown Debian runtime: {runtime}")
    packages = document[REPORT_FORMATS[kind][3]]
    names = {package["name"] for package in packages}
    forbidden = {"apt", "bash", "dpkg"}
    if runtime == "static":
        forbidden.add("libc6")
    if names & forbidden:
        raise ValueError(f"{kind} {runtime} runtime contains unexpected packages: {', '.join(sorted(names & forbidden))}")
    required = {"base-files", "libc6"} if runtime == "base" else {"base-files"}
    arches = package_arches(platform)
    present = {p["name"] for p in packages if p["name"] in required and debian_package(kind, p, arches)}
    if required - present:
        raise ValueError(f"{kind} {runtime} runtime lacks Debian packages: {', '.join(sorted(required - present))}")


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
    return statement["predicate"]


def _same_json(left, right):
    # JSON numbers compare by value, but Python also equates True with 1.
    if isinstance(left, dict):
        return (isinstance(right, dict) and left.keys() == right.keys()
                and all(_same_json(value, right[key]) for key, value in left.items()))
    if isinstance(left, list):
        return (isinstance(right, list) and len(left) == len(right)
                and all(_same_json(a, b) for a, b in zip(left, right)))
    return isinstance(left, bool) == isinstance(right, bool) and left == right


def verify_attestations(image, key, expected_reports=None, *, require_tini=False, platform=None, slim=False,
                        runtime=None):
    repository, separator, digest = image.rpartition("@sha256:")
    if not repository or not separator or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError(f"expected a platform image by sha256 digest: {image}")

    for kind in PREDICATE_TYPES:
        if expected_reports is not None:
            if kind not in expected_reports:
                raise ValueError(f"{image}: missing expected {kind} report")
            expected = json.loads(expected_reports[kind].read_bytes())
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
                predicate = _check_envelope(envelope, kind, digest)
                if require_tini:
                    validate_tini(kind, predicate, platform)
                if slim:
                    validate_slim_tools(kind, predicate, platform)
                if runtime is not None:
                    validate_runtime(kind, predicate, platform, runtime)
                if expected_reports is not None and not _same_json(predicate, expected):
                    raise ValueError("signed predicate differs from this run's report")
            except ValueError as exc:
                failure = str(exc)
            else:
                break
        else:
            raise ValueError(f"{image}: no valid {kind} attestation: {failure}")
