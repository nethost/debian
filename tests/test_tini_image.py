import copy
import gzip
import hashlib
import io
import json
from pathlib import Path
import shutil
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import tini_image as tini


PLATFORMS = [
    ("amd64", "", "amd64"), ("arm64", "v8", "arm64"), ("arm", "v7", "armhf"),
    ("ppc64le", "", "ppc64el"), ("riscv64", "", "riscv64"), ("s390x", "", "s390x"),
]


def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def tar_bytes(files, mode="w:xz"):
    target = io.BytesIO()
    with tarfile.open(fileobj=target, mode=mode) as archive:
        for name, content in files.items():
            member = tarfile.TarInfo("./" + name)
            member.size = len(content)
            archive.addfile(member, io.BytesIO(content))
    return target.getvalue()


def package(arch):
    control = f"Package: tini\nVersion: {tini.PACKAGE_VERSION}\nArchitecture: {arch}\n".encode()
    parts = {
        "debian-binary": b"2.0\n",
        "data.tar.xz": tar_bytes({
            "usr/bin/tini-static": b"static:" + arch.encode(), "usr/bin/tini": b"dynamic",
            "usr/share/doc/tini/copyright": b"license",
        }),
        "control.tar.xz": tar_bytes({"control": control}),
    }
    payload = bytearray(b"!<arch>\n")
    for name, data in parts.items():
        payload.extend(f"{name:<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(data):<10}`\n".encode())
        payload.extend(data)
        if len(data) % 2:
            payload.extend(b"\n")
    return bytes(payload)


class TiniImageTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.base = self.root / "upstream"
        self.blobs = self.base / "blobs" / "sha256"
        self.blobs.mkdir(parents=True)
        (self.base / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')

    def put(self, media_type, data):
        if isinstance(data, dict):
            data = json.dumps(data).encode()
        key = sha(data)
        (self.blobs / key[7:]).write_bytes(data)
        return {"digest": key, "size": len(data), "mediaType": media_type}

    def write_index(self, platforms, runtime=None):
        descriptors = []
        base_layer = self.put(tini.OCI + "layer.v1.tar", tar_bytes({
            "etc/timezone": b"Etc/UTC\n", "etc/localtime": b"TZif fixture",
        }, mode="w"))
        for arch, variant, _ in platforms:
            platform = {"os": "linux", "architecture": arch}
            if variant:
                platform["variant"] = variant
            config = {
                **platform, "created": "1970-01-01T00:00:00Z",
                "config": runtime if runtime is not None else {"Env": ["PATH=/usr/bin"], "User": "0"},
                "rootfs": {"type": "layers", "diff_ids": [base_layer["digest"]]},
                "history": [{"created_by": "base"}],
            }
            manifest = {
                "schemaVersion": 2, "mediaType": tini.MANIFEST, "layers": [base_layer],
                "config": self.put(tini.OCI + "config.v1+json", config),
                "annotations": {"test": "original"},
            }
            descriptors.append({**self.put(tini.MANIFEST, manifest), "platform": platform})
        index = {"schemaVersion": 2, "mediaType": tini.INDEX, "manifests": descriptors}
        root = self.put(tini.INDEX, index)
        (self.base / "index.json").write_text(json.dumps({**index, "manifests": [root]}))
        return root

    def build(self, directory, upstream_digest):
        def copy_from_registry(command, check):
            self.assertTrue(check)
            self.assertEqual(command, [
                "regctl", "image", "copy", "test.invalid/base@" + upstream_digest,
                f"ocidir://{directory.resolve()}:upstream",
            ])
            shutil.copytree(self.base, directory, dirs_exist_ok=True)

        with patch.object(tini.subprocess, "run", side_effect=copy_from_registry), \
                patch.object(tini, "download_package", side_effect=package):
            return tini.build_image("test.invalid/base", upstream_digest, directory)

    @staticmethod
    def read(layout, descriptor):
        data = (layout / "blobs" / "sha256" / descriptor["digest"][7:]).read_bytes()
        assert len(data) == descriptor["size"] and sha(data) == descriptor["digest"]
        return data

    def test_build_preserves_each_platform_and_adds_only_the_static_payload(self):
        upstream = self.write_index(PLATFORMS, {
            "Entrypoint": ["/previous-init"], "Cmd": ["/app", "--flag", "arg with space"],
            "Env": ["PATH=/usr/bin", "TZ=Pacific/Auckland"], "User": "65532:65532",
        })
        out = self.root / "out"
        ref, key = self.build(out, upstream["digest"])
        self.assertEqual(ref, "ocidir://" + str(out.resolve()))
        self.assertEqual(self.build(self.root / "again", upstream["digest"])[1], key)
        self.assertNotEqual(key, upstream["digest"])
        result, = json.loads((out / "index.json").read_bytes())["manifests"]
        self.assertEqual(result["digest"], key)
        original = json.loads(self.read(self.base, upstream))
        derived = json.loads(self.read(out, result))
        self.assertEqual(len(derived["manifests"]), len(PLATFORMS))
        for old, new, (_, _, arch) in zip(original["manifests"], derived["manifests"], PLATFORMS):
            self.assertEqual(new["platform"], old["platform"])
            before = json.loads(self.read(self.base, old))
            after = json.loads(self.read(out, new))
            expected_manifest = copy.deepcopy(before)
            expected_manifest["layers"].append(after["layers"][-1])
            expected_manifest["config"] = after["config"]
            self.assertEqual(after, expected_manifest)
            self.assertEqual(self.read(out, after["layers"][0]), self.read(self.base, before["layers"][0]))

            layer = gzip.decompress(self.read(out, after["layers"][-1]))
            with tarfile.open(fileobj=io.BytesIO(layer)) as archive:
                self.assertEqual(set(archive.getnames()), {
                    "usr/bin/tini", "usr/share/doc/tini/copyright", "var/lib/dpkg/status.d/tini",
                })
                binary = archive.getmember("usr/bin/tini")
                self.assertEqual((binary.mode, binary.uid, binary.gid, binary.mtime), (0o755, 0, 0, 0))
                self.assertEqual(archive.extractfile(binary).read(), b"static:" + arch.encode())
                self.assertEqual(archive.extractfile("usr/share/doc/tini/copyright").read(), b"license")
                status = archive.extractfile("var/lib/dpkg/status.d/tini").read().decode()
                self.assertIn(f"Architecture: {arch}\n", status)
                self.assertIn("Status: install ok installed\n", status)
            cfg = json.loads(self.read(out, after["config"]))
            old_cfg = json.loads(self.read(self.base, before["config"]))
            self.assertEqual(cfg["rootfs"]["diff_ids"].pop(), sha(layer))
            self.assertIn(tini.PACKAGE_VERSION, cfg["history"].pop()["created_by"])
            old_cfg["config"]["Entrypoint"] = ["/usr/bin/tini", "--"]
            self.assertEqual(cfg, old_cfg)

    def test_upstream_without_entrypoint_cmd_or_tz_gets_only_the_tini_entrypoint(self):
        runtime = {"Env": ["PATH=/usr/bin", "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt"],
                   "User": "0", "WorkingDir": "/"}
        upstream = self.write_index(PLATFORMS, runtime)
        out = self.root / "out"
        self.build(out, upstream["digest"])
        result, = json.loads((out / "index.json").read_bytes())["manifests"]
        index = json.loads(self.read(out, result))
        self.assertEqual(len(index["manifests"]), len(PLATFORMS))
        for descriptor in index["manifests"]:
            with self.subTest(platform=descriptor["platform"]):
                manifest = json.loads(self.read(out, descriptor))
                config = json.loads(self.read(out, manifest["config"]))["config"]
                self.assertEqual(config, {**runtime, "Entrypoint": ["/usr/bin/tini", "--"]})

    def test_rejects_incomplete_platforms_and_mislabeled_packages(self):
        partial = self.write_index(PLATFORMS[:1])
        with self.assertRaisesRegex(ValueError, "missing Tini platforms"):
            self.build(self.root / "partial", partial["digest"])
        with self.assertRaisesRegex(ValueError, "Architecture"):
            tini.tini_layer(package("armhf"), "arm64")

    def test_download_verifies_byte_length_and_sha256(self):
        good = b"archive"
        with patch.dict(tini.PACKAGES, {"amd64": (len(good), sha(good)[7:])}):
            for bad in (b"short", b"corrupt", good + b"x"):
                with self.subTest(bad=bad), patch.object(tini, "urlopen", return_value=io.BytesIO(bad)):
                    with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                        tini.download_package("amd64")
            with patch.object(tini, "urlopen", return_value=io.BytesIO(good)):
                self.assertEqual(tini.download_package("amd64"), good)


if __name__ == "__main__":
    unittest.main()
