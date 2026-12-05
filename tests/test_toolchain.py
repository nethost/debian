import gzip
import hashlib
import io
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from toolchain import delta


def archive(path, entries, timestamp):
    with tarfile.open(path, "w") as output:
        for name, value in entries.items():
            info = tarfile.TarInfo(name)
            info.mtime = timestamp
            if value is None:
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                output.addfile(info)
            elif isinstance(value, tuple):
                info.type, info.linkname = tarfile.LNKTYPE, value[0]
                output.addfile(info)
            else:
                info.size = len(value)
                output.addfile(info, io.BytesIO(value))


class ToolchainDeltaTest(unittest.TestCase):
    def test_overlay_preserves_links_removes_missing_paths_and_ignores_guest_state(self):
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            blobs = work / "blobs"
            blobs.mkdir()
            original = work / "base.tar"
            archive(original, {
                "./unchanged": b"keep", "./changed": b"base", "./obsolete": None,
                "./obsolete/file": b"deleted", "./etc/resolv.conf": b"upstream DNS",
            }, 100)
            checksum = hashlib.sha256(original.read_bytes()).hexdigest()
            original.rename(blobs / checksum)
            layers = [{"digest": "sha256:" + checksum}]
            contents = {
                "./unchanged": b"keep", "./changed": b"toolchain", "./compiler": b"gcc",
                "./gcc": ("./compiler",), "./cc": ("./compiler",), "./var/log/dpkg.log": b"varies by build",
                "./etc/resolv.conf": b"builder DNS",
            }
            image = work / "target.tar"
            archive(image, contents, 200)
            descriptor, diff_id = delta(blobs, layers, image, work)
            compressed = (blobs / descriptor["digest"][7:]).read_bytes()
            self.assertEqual(descriptor["size"], len(compressed))
            self.assertEqual(descriptor["digest"], "sha256:" + hashlib.sha256(compressed).hexdigest())
            raw = gzip.decompress(compressed)
            self.assertEqual(diff_id, "sha256:" + hashlib.sha256(raw).hexdigest())
            with tarfile.open(fileobj=io.BytesIO(raw)) as overlay:
                self.assertEqual(overlay.getnames(), [".wh.obsolete", "changed", "compiler", "gcc", "cc"])
                self.assertEqual(overlay.extractfile("changed").read(), b"toolchain")
                self.assertEqual(overlay.getmember("gcc").linkname, "compiler")
                self.assertEqual(overlay.extractfile("gcc").read(), b"gcc")
                self.assertEqual(overlay.extractfile("cc").read(), b"gcc")
            contents["./var/log/dpkg.log"] = b"another run"
            archive(image, dict(reversed(list(contents.items()))), 300)
            self.assertEqual(delta(blobs, layers, image, work), (descriptor, diff_id))
