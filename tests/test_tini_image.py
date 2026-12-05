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


def tar_bytes(files, mode="w:xz", directories=()):
    target = io.BytesIO()
    with tarfile.open(fileobj=target, mode=mode) as archive:
        for name in directories:
            member = tarfile.TarInfo("./" + name if name else ".")
            member.type, member.mode = tarfile.DIRTYPE, 0o755
            archive.addfile(member)
        for name, content in files.items():
            member = tarfile.TarInfo("./" + name)
            member.size = len(content)
            member.mode = 0o755 if name.startswith("usr/bin/") else 0o644
            archive.addfile(member, io.BytesIO(content))
    return target.getvalue()


def package(arch, extra_control=None):
    control = f"Package: tini\nVersion: {tini.PACKAGE_VERSION}\nArchitecture: {arch}\n".encode()
    files = {
        "usr/bin/tini-static": b"static:" + arch.encode(), "usr/bin/tini": b"dynamic:" + arch.encode(),
        "usr/share/doc/tini/copyright": b"license",
        "usr/share/doc/tini/changelog.Debian.gz": b"changelog",
        f"usr/share/doc/tini/changelog.Debian.{arch}.gz": b"build changelog",
    }
    checksums = "".join(f"{hashlib.md5(data).hexdigest()}  {name}\n" for name, data in files.items())
    parts = {
        "debian-binary": b"2.0\n",
        "data.tar.xz": tar_bytes(files, directories=("", "usr", "usr/bin", "usr/share", "usr/share/doc",
                                                      "usr/share/doc/tini")),
        "control.tar.xz": tar_bytes({"control": control, "md5sums": checksums.encode(), **(extra_control or {})},
                                    directories=("",)),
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

    def write_index(self, platforms, runtime=None, attestation=False):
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
            descriptors.append({**self.put(tini.MANIFEST, manifest), "platform": platform, "annotations": {
                "org.opencontainers.image.base.name": "scratch", "org.opencontainers.image.revision": "upstream",
                "org.opencontainers.image.source": "https://github.com/debuerreotype/docker-debian-artifacts.git",
            }})
        if attestation:
            descriptors.append({**descriptors[0], "platform": {"os": "unknown", "architecture": "unknown"},
                                "annotations": {"vnd.docker.reference.type": "attestation-manifest"}})
        index = {"schemaVersion": 2, "mediaType": tini.INDEX, "manifests": descriptors}
        root = self.put(tini.INDEX, index)
        (self.base / "index.json").write_text(json.dumps({**index, "manifests": [root]}))
        return root

    def build(self, directory, upstream_digest, *, slim=False, tag=None):
        def copy_from_registry(command, check):
            self.assertTrue(check)
            self.assertEqual(command, [
                "regctl", "image", "copy", "test.invalid/base@" + upstream_digest,
                f"ocidir://{directory.resolve()}:upstream",
            ])
            shutil.copytree(self.base, directory, dirs_exist_ok=True)

        def get_status(command):
            tool, group, action, ref, path = command
            self.assertEqual((tool, group, action, path), ("regctl", "image", "get-file", "/var/lib/dpkg/status"))
            self.assertTrue(ref.startswith(f"ocidir://{directory.resolve()}@sha256:"))
            manifest = json.loads((self.blobs / ref.split("@sha256:")[1]).read_bytes())
            config = json.loads(self.read(self.base, manifest["config"]))
            return f"Package: base-files\nArchitecture: {config['architecture']}\nStatus: install ok installed\n\n".encode()

        def build_toolchain(directory, children):
            self.assertTrue(slim, "production build requested a compiler layer")
            self.assertEqual(len(children), 6)
            blobs = directory / "blobs" / "sha256"
            layers = {}
            for child in children:
                platform = child["platform"]["architecture"]
                raw = tar_bytes({"usr/bin/gcc": ("compiler for " + platform).encode()}, mode="w")
                descriptor = tini.write_blob(blobs, gzip.compress(raw, mtime=0),
                                             {"mediaType": tini.OCI + "layer.v1.tar+gzip"})
                layers[child["digest"]] = (descriptor, sha(raw))
            return layers

        with patch.object(tini.subprocess, "run", side_effect=copy_from_registry), \
                patch.object(tini.subprocess, "check_output", side_effect=get_status), \
                patch.object(tini, "build_toolchain_layers", side_effect=build_toolchain), \
                patch.object(tini, "download_package", side_effect=package):
            return tini.build_image("test.invalid/base", upstream_digest, directory, slim=slim, tag=tag)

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

    def test_retagging_legacy_runtime_as_base_preserves_all_signed_digests(self):
        upstream = self.write_index(PLATFORMS)
        old, base = self.root / "old", self.root / "base"
        _, old_digest = self.build(old, upstream["digest"])
        _, base_digest = self.build(base, upstream["digest"], tag="13-base")
        self.assertEqual(old_digest, base_digest)
        for layout, tag in ((old, "13"), (base, "13-base")):
            root, = json.loads((layout / "index.json").read_bytes())["manifests"]
            self.assertEqual(root["annotations"]["org.opencontainers.image.ref.name"], tag)

    def test_slim_keeps_bash_and_installs_the_whole_owned_package_on_six_platforms(self):
        runtime = {"Entrypoint": [], "Cmd": ["bash"], "Env": ["PATH=/usr/bin"]}
        platforms = PLATFORMS + [("386", "", "i386"), ("arm", "v5", "armel")]
        upstream = self.write_index(platforms, runtime, attestation=True)
        out = self.root / "slim"
        _, key = self.build(out, upstream["digest"], slim=True)
        self.assertEqual(self.build(self.root / "again", upstream["digest"], slim=True)[1], key)
        root, = json.loads((out / "index.json").read_bytes())["manifests"]
        self.assertEqual(root["annotations"]["org.opencontainers.image.ref.name"], "13-slim")
        manifests = json.loads(self.read(out, root))["manifests"]
        original = json.loads(self.read(self.base, upstream))["manifests"]
        self.assertEqual(len(manifests), len(PLATFORMS))
        for descriptor, base_descriptor, (cpu, variant, arch) in zip(manifests, original, PLATFORMS):
            with self.subTest(arch=arch):
                self.assertEqual(descriptor["annotations"], {
                    "org.opencontainers.image.base.name": "docker.io/library/debian:13-slim",
                    "org.opencontainers.image.base.digest": base_descriptor["digest"],
                    "org.opencontainers.image.source": "https://github.com/nethost/debian",
                    "org.opencontainers.image.version": "13-slim",
                })
                self.assertEqual(descriptor["platform"].get("variant", ""), variant)
                self.assertEqual(descriptor["platform"]["architecture"], cpu)
                manifest = json.loads(self.read(out, descriptor))
                config = json.loads(self.read(out, manifest["config"]))
                self.assertEqual(config["config"], {**runtime, "Entrypoint": ["/usr/bin/tini", "--"]})
                self.assertEqual(len(manifest["layers"]), 3)
                raw = gzip.decompress(self.read(out, manifest["layers"][-1]))
                self.assertEqual(config["rootfs"]["diff_ids"][-1], sha(raw))
                with tarfile.open(fileobj=io.BytesIO(raw)) as layer:
                    self.assertEqual(layer.extractfile("./usr/bin/gcc").read(), ("compiler for " + cpu).encode())
                with tarfile.open(fileobj=io.BytesIO(self.read(out, manifest["layers"][-2]))) as layer:
                    files = {m.name: layer.extractfile(m).read() for m in layer}
                    self.assertEqual(layer.getmember("usr/bin/tini").mode, 0o755)
                ledger = "var/lib/dpkg/info/tini."
                base, installed = files.pop("var/lib/dpkg/status").decode().strip().split("\n\n")
                self.assertEqual(base, f"Package: base-files\nArchitecture: {cpu}\nStatus: install ok installed")
                self.assertEqual(set(installed.splitlines()), {"Package: tini", f"Version: {tini.PACKAGE_VERSION}",
                                                            f"Architecture: {arch}", "Status: install ok installed"})
                owners = files.pop(ledger + "list").decode().splitlines()
                checksums = files.pop(ledger + "md5sums").decode().splitlines()
                self.assertEqual(files, {
                    "usr/bin/tini": b"dynamic:" + arch.encode(), "usr/bin/tini-static": b"static:" + arch.encode(),
                    "usr/share/doc/tini/copyright": b"license", "usr/share/doc/tini/changelog.Debian.gz": b"changelog",
                    f"usr/share/doc/tini/changelog.Debian.{arch}.gz": b"build changelog",
                })
                self.assertEqual(set(owners), {"/.", "/usr", "/usr/bin", "/usr/share", "/usr/share/doc",
                                               "/usr/share/doc/tini"} | {"/" + path for path in files})
                self.assertEqual(set(checksums), {f"{hashlib.md5(data).hexdigest()}  {path}"
                                                  for path, data in files.items()})

        with self.assertRaisesRegex(ValueError, "unsupported or duplicate"):
            self.build(self.root / "strict-runtime", upstream["digest"])

    def test_slim_rejects_packages_requiring_scripts_and_conflicting_status(self):
        with self.assertRaisesRegex(ValueError, "script-free"):
            tini.tini_layer(package("amd64", {"postinst": b"exit 1"}), "amd64", b"Package: base-files\n")
        with self.assertRaisesRegex(ValueError, "without Tini"):
            tini.tini_layer(package("amd64"), "amd64", b"Package: tini\nStatus: install ok installed\n")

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
