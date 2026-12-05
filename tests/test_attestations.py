import base64
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from attestations import PREDICATE_TYPES, validate_sbom, validate_slim_tools, validate_tini, verify_attestations
from tini_image import PACKAGE_VERSION


SPDX = {
    "SPDXID": "SPDXRef-DOCUMENT",
    "spdxVersion": "SPDX-2.3",
    "dataLicense": "CC0-1.0",
    "name": "debian",
    "documentNamespace": "https://example.invalid/sbom/1",
    "creationInfo": {"created": "2026-01-01T00:00:00Z", "creators": ["Tool: syft"]},
    "packages": [{"SPDXID": "SPDXRef-libc", "name": "libc6", "downloadLocation": "NOASSERTION"}],
}
CYCLONEDX = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "components": [{"name": "libc6", "type": "library", "licenses": [{"license": {"id": "MIT"}}]}],
}
SHA256 = "1" * 64
IMAGE = f"registry.invalid/debian@sha256:{SHA256}"


def envelope(kind, document):
    payload = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "registry.invalid/debian", "digest": {"sha256": SHA256}}],
        "predicateType": PREDICATE_TYPES[kind],
        "predicate": document,
    }
    return json.dumps({
        "payloadType": "application/vnd.in-toto+json",
        "payload": base64.b64encode(json.dumps(payload).encode()).decode(),
    })


def tini_document(kind, purl, version=PACKAGE_VERSION):
    if kind == "spdxjson":
        return dict(SPDX, packages=[{
            "SPDXID": "SPDXRef-Package-deb-tini", "name": "tini", "versionInfo": version,
            "downloadLocation": "NOASSERTION", "externalRefs": [{
                "referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": purl,
            }],
        }])
    return dict(CYCLONEDX, components=[{"name": "tini", "type": "library", "version": version, "purl": purl}])


class AttestationTest(unittest.TestCase):
    @patch("urllib.request.urlopen", side_effect=AssertionError("schema lookup used the network"))
    def test_pinned_schemas_and_nonempty_inventory(self, urlopen):
        validate_sbom("spdxjson", SPDX)
        validate_sbom("cyclonedx", CYCLONEDX)
        bad_license = deepcopy(CYCLONEDX)
        bad_license["components"][0]["licenses"][0]["license"]["id"] = "not-an-SPDX-id"
        for kind, document in [
            ("spdxjson", dict(SPDX, spdxVersion="SPDX-2.99")),
            ("spdxjson", dict(SPDX, creationInfo={})),
            ("spdxjson", dict(SPDX, packages=[{"name": "libc6"}])),
            ("spdxjson", dict(SPDX, packages=[])),
            ("cyclonedx", dict(CYCLONEDX, specVersion="1.99")),
            ("cyclonedx", dict(CYCLONEDX, components=[{"name": "libc6"}])),
            ("cyclonedx", dict(CYCLONEDX, components=[])),
            ("cyclonedx", dict(CYCLONEDX, signature={"algorithm": "invalid"})),
            ("cyclonedx", bad_license),
        ]:
            with self.subTest(kind=kind, document=document), self.assertRaises(ValueError):
                validate_sbom(kind, document)
        urlopen.assert_not_called()

    def test_debian_tini_matches_release_package_and_oci_platform(self):
        prefix = "pkg:deb/debian/tini@" + quote(PACKAGE_VERSION, safe="")
        arch_cases = {"linux/amd64": "amd64", "linux/arm64/v8": "arm64", "linux/arm/v7": "armhf",
                      "linux/ppc64le": "ppc64el", "linux/s390x": "s390x", "linux/riscv64": "riscv64"}
        for kind in PREDICATE_TYPES:
            for platform, arch in arch_cases.items():
                with self.subTest(kind=kind, platform=platform):
                    doc = tini_document(kind, f"{prefix}?arch={arch}&distro=debian-13.8")
                    validate_sbom(kind, doc)
                    validate_tini(kind, doc, platform)
            purl = f"{prefix}?arch=arm64&distro=debian-13.8"
            for invalid in [
                purl.replace("pkg:deb/debian/", "pkg:npm/"),
                purl.replace("/debian/", "/ubuntu/"),
                purl.replace("/tini@", "/different@"),
                purl.replace(quote(PACKAGE_VERSION, safe=""), "9.9"),
                purl.replace("arm64", "amd64"),
                purl.replace("arch=arm64", "arch=amd64&arch=arm64"),
                purl.replace("debian-13.8", "debian-12"),
                purl + "#usr/bin/tini",
            ]:
                with self.subTest(kind=kind, purl=invalid), self.assertRaisesRegex(ValueError, "tini"):
                    validate_tini(kind, tini_document(kind, invalid), "linux/arm64")
            with self.assertRaisesRegex(ValueError, "tini"):
                validate_tini(kind, tini_document(kind, purl, version="9.9"), "linux/arm64")
            old_package = tini_document(kind, purl.replace(quote(PACKAGE_VERSION, safe=""), "9.9"), version="9.9")
            with self.assertRaisesRegex(ValueError, "tini"):
                validate_tini(kind, old_package, "linux/arm64")

    def test_signed_tini_required_in_both_reports(self):
        purl = "pkg:deb/debian/tini@" + quote(PACKAGE_VERSION, safe="") + "?arch=armhf&distro=debian-13"
        historical = {"spdxjson": SPDX, "cyclonedx": CYCLONEDX}
        replies = {kind: envelope(kind, doc) for kind, doc in historical.items()}

        def cosign(args, **kwargs):
            return subprocess.CompletedProcess(args, 0, stdout=replies[args[args.index("--type") + 1]])

        with patch("attestations.subprocess.run", cosign):
            verify_attestations(IMAGE, "test.pub")
            for kind in historical:
                with self.assertRaisesRegex(ValueError, kind + ".*tini"):
                    verify_attestations(IMAGE, "test.pub", require_tini=True, platform="linux/arm/v7")
                replies[kind] += "\n" + envelope(kind, tini_document(kind, purl))
            verify_attestations(IMAGE, "test.pub", require_tini=True, platform="linux/arm/v7")
            with self.assertRaisesRegex(ValueError, "tini"):
                verify_attestations(IMAGE, "test.pub", require_tini=True, platform="linux/arm64")

    def test_slim_requires_native_debian_build_tools_in_each_signed_report(self):
        replies = {}
        documents = {}
        for kind, field in (("spdxjson", "packages"), ("cyclonedx", "components")):
            document = deepcopy(SPDX if kind == "spdxjson" else CYCLONEDX)
            for name in ("apt", "bash", "dpkg", "gcc", "make", "libc6-dev", "g++"):
                purl = f"pkg:deb/debian/{quote(name, safe='')}@14?arch=arm64&distro=debian-13.8"
                entry = tini_document(kind, purl, "14")[field][0]
                entry["name"] = name
                if kind == "spdxjson":
                    entry["SPDXID"] = "SPDXRef-" + name.replace("+", "x")
                document[field].append(entry)
            validate_slim_tools(kind, document, "linux/arm64/v8")
            with self.assertRaisesRegex(ValueError, "gcc"):
                validate_slim_tools(kind, document, "linux/amd64")
            documents[kind] = document
            replies[kind] = envelope(kind, document)

        def cosign(args, **kwargs):
            return subprocess.CompletedProcess(args, 0, stdout=replies[args[args.index("--type") + 1]])

        with patch("attestations.subprocess.run", cosign):
            verify_attestations(IMAGE, "test.pub", platform="linux/arm64/v8", slim=True)
            for kind, field in (("spdxjson", "packages"), ("cyclonedx", "components")):
                damaged = deepcopy(documents[kind])
                entry = damaged[field][-1]
                if kind == "spdxjson":
                    entry["externalRefs"] = []
                else:
                    entry["purl"] = "pkg:npm/gcc@14"
                replies[kind] = envelope(kind, damaged)
                with self.assertRaisesRegex(ValueError, r"g\+\+"):
                    verify_attestations(IMAGE, "test.pub", platform="linux/arm64/v8", slim=True)
                replies[kind] = envelope(kind, documents[kind])

    def test_slim_package_licenses_are_recognized_by_cyclonedx(self):
        document = deepcopy(CYCLONEDX)
        document["components"][0]["licenses"] = [
            {"license": {"id": license_id}} for license_id in ("SMAIL-GPL", "Artistic-dist")
        ]
        validate_sbom("cyclonedx", document)

    def test_publish_requires_current_predicates_but_verification_accepts_history(self):
        current = {"spdxjson": SPDX, "cyclonedx": CYCLONEDX}
        older = {"spdxjson": dict(SPDX, name="older"), "cyclonedx": dict(CYCLONEDX, version=2)}
        replies = {kind: envelope(kind, doc) for kind, doc in older.items()}

        def cosign(args, **kwargs):
            return subprocess.CompletedProcess(args, 0, stdout=replies[args[args.index("--type") + 1]])

        with tempfile.TemporaryDirectory() as temp, patch("attestations.subprocess.run", cosign):
            paths = {}
            for kind, document in current.items():
                paths[kind] = Path(temp) / kind
                paths[kind].write_text(json.dumps(document, sort_keys=True, indent=2))
            verify_attestations(IMAGE, "test.pub")
            for kind in current:
                with self.assertRaisesRegex(ValueError, kind):
                    verify_attestations(IMAGE, "test.pub", paths)
                replies[kind] += "\n" + envelope(kind, current[kind])
            verify_attestations(IMAGE, "test.pub", paths)
