import base64
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from attestations import PREDICATE_TYPES, validate_sbom, verify_attestations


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
