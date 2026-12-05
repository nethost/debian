import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from fake_cli import INDEX, PLATFORMS, predicate_path


ROOT = Path(__file__).resolve().parents[1]
SOURCE = "upstream.invalid/distroless/base-nossl-debian"
MIRRORS = ["one.invalid/nethost/debian", "two.invalid/nethost/debian"]


class ImageWorkflowTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.sandbox = Path(temporary.name)
        self.work = self.sandbox / "repo"
        self.work.mkdir()
        shutil.copy2(ROOT / "Makefile", self.work)
        shutil.copytree(ROOT / "scripts", self.work / "scripts")
        self.bin = self.sandbox / "bin"
        self.bin.mkdir()
        for name in ("regctl", "syft", "cosign"):
            command = self.bin / name
            shutil.copyfile(ROOT / "tests" / "fake_cli.py", command)
            command.chmod(0o755)
        self.key = self.sandbox / "test.key"
        self.pub = self.sandbox / "test.pub"
        self.default_pub = self.work / "keys" / "debian-13.pub"
        self.default_pub.parent.mkdir()
        for key in (self.key, self.pub, self.default_pub):
            key.write_text("test fixture")
        self.trace = self.sandbox / "trace"
        self.trace.mkdir()

    def start(self, target, mirrors=MIRRORS[:1], trace=None, signing_key=None,
              verify_key=None, **overrides):
        env = {
            **os.environ,
            "PATH": str(self.bin) + os.pathsep + os.environ["PATH"],
            "TMPDIR": str(self.sandbox),
            "FAKE_CLI_DIR": str(trace or self.trace),
            "COSIGN_PASSWORD": "test-passphrase",
            **overrides,
        }
        for name in ("VERSIONS", "MAKEFLAGS", "MAKEOVERRIDES", "MFLAGS"):
            env.pop(name, None)
        key_args = []
        if signing_key is not None:
            key_args.append(f"COSIGN_KEY={signing_key}")
        if verify_key is not None:
            key_args.append(f"VERIFY_KEY={verify_key}")
        return subprocess.Popen(
            [
                "make", target, f"SRC_PREFIX={SOURCE}",
                f"DST_REGISTRIES={' '.join(mirrors)}",
                *key_args,
            ],
            cwd=self.work, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True,
        )

    def finish(self, process, success):
        try:
            output, _ = process.communicate(timeout=30)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            raise
        self.assertEqual(process.returncode == 0, success, output)

    def calls(self, trace=None):
        return [
            json.loads(line)
            for line in ((trace or self.trace) / "calls.jsonl").read_text().splitlines()
        ]

    def cosign_commands(self):
        return [call["args"] for call in self.calls() if call["tool"] == "cosign"]

    def keys_used(self, *commands):
        return {
            self.work / args[args.index("--key") + 1]
            for args in self.cosign_commands() if args[0] in commands and "--key" in args
        }

    def test_process_promotes_verified_digests_and_scans_once_per_platform(self):
        self.finish(self.start("process", MIRRORS), success=True)
        source = f"{SOURCE}13"
        calls = self.calls()
        tools = [(c["tool"], c["args"]) for c in calls]
        source_checks = [
            (i, a) for i, (t, a) in enumerate(tools)
            if t == "cosign" and "--certificate-identity" in a
        ]
        self.assertEqual(len(source_checks), 1)
        checked_at, source_args = source_checks[0]
        self.assertIn(source + "@" + INDEX, source_args)
        self.assertIn("https://accounts.google.com", source_args)
        self.assertIn("keyless@distroless.iam.gserviceaccount.com", source_args)
        source_digests = [
            a[-1] for t, a in tools if t == "regctl" and a[:2] == ["image", "digest"]
            and a[-1].startswith(SOURCE)
        ]
        self.assertEqual(source_digests, [source + ":latest"])

        scans = [a for t, a in tools if t == "syft"]
        self.assertEqual(len(scans), len(PLATFORMS))
        for arch, child in PLATFORMS.items():
            scan, = [a for a in scans if any(arg.endswith("@" + child) for arg in a)]
            self.assertIn("linux/" + arch, scan)
            formats = {arg.split("@")[0].split("=")[0] for arg in scan if "=" in arg}
            self.assertEqual(formats, {"spdx-json", "cyclonedx-json"})

        for mirror in MIRRORS:
            locked = mirror + "@" + INDEX
            staging, = [
                i for i, (t, a) in enumerate(tools) if t == "regctl"
                and a[:2] == ["image", "copy"] and a[-2:] == [source + "@" + INDEX, locked]
            ]
            self.assertLess(checked_at, staging)
            publish, = [
                i for i, (t, a) in enumerate(tools) if t == "regctl"
                and a[:2] == ["image", "copy"] and a[-2:] == [locked, mirror + ":13"]
            ]
            local_checks = [
                i for i, (t, a) in enumerate(tools) if t == "cosign"
                and a[0] == "verify" and a[-1] == locked
            ]
            self.assertTrue(any(staging < i < publish for i in local_checks))
            for architecture, child in PLATFORMS.items():
                subject = mirror + "@" + child
                for command in ("attest", "verify-attestation"):
                    types = {
                        a[a.index("--type") + 1] for t, a in tools[staging:publish]
                        if t == "cosign" and a[0] == command and a[-1] == subject
                    }
                    self.assertEqual(types, {"spdxjson", "cyclonedx"})
                for kind, collection in (("spdxjson", "packages"), ("cyclonedx", "components")):
                    attached = json.loads(predicate_path(self.trace, subject, kind).read_text())
                    self.assertEqual([p["name"] for p in attached[collection]], ["libc6:" + architecture])
        writes = [c for c in calls if c["tool"] == "cosign" and c["args"][0] in ("sign", "attest")]
        self.assertEqual(sum(c["args"][0] == "sign" for c in writes), len(MIRRORS))
        self.assertTrue(all(c["password_inherited"] for c in writes))
        self.assertTrue(all("@" in c["args"][-1] for c in writes))
        self.assertEqual(self.keys_used("sign", "attest"), {
            Path.home() / ".config/cosign/nethost-debian/debian-13.key"
        })
        self.assertEqual(self.keys_used("verify", "verify-attestation"), {self.default_pub})

    def test_process_accepts_custom_signing_and_verification_keys(self):
        self.finish(self.start("process", signing_key=self.key, verify_key=self.pub), success=True)
        self.assertEqual(self.keys_used("sign", "attest"), {self.key})
        self.assertEqual(self.keys_used("verify", "verify-attestation"), {self.pub})

    def test_shanghai_acr_uses_legacy_format_only_for_signing_and_attesting(self):
        host = "registry.cn-shanghai.aliyuncs.com"
        acr = f"{host}/nethost/debian"
        mirrors = [
            acr, "docker.io/nethost/debian", "quay.io/nethost/debian", "ghcr.io/nethost/debian",
            f"{host}.invalid/nethost/debian", f"mirror.invalid/{acr}",
        ]
        self.finish(self.start("process", mirrors, COSIGN_DOCKER_MEDIA_TYPES="0"), success=True)
        self.finish(self.start("verify", [acr], COSIGN_DOCKER_MEDIA_TYPES="0"), success=True)

        expected = {("sign", f"{acr}@{INDEX}", None)}
        expected.update(
            ("attest", f"{acr}@{child}", kind)
            for child in PLATFORMS.values() for kind in ("spdxjson", "cyclonedx")
        )
        legacy_flags = {"--new-bundle-format=false", "--use-signing-config=false"}
        skip_tlog = {"--tlog-upload=false", "--insecure-ignore-tlog", "--insecure-ignore-tlog=true"}
        seen = []
        for call in self.calls():
            args = call["args"]
            kind = args[args.index("--type") + 1] if "--type" in args else None
            operation = (args[0], args[-1], kind)
            legacy = call["tool"] == "cosign" and operation in expected
            if legacy:
                seen.append(operation)
            flags = [a for a in args if a.startswith(("--new-bundle-format", "--use-signing-config"))]
            self.assertCountEqual(flags, legacy_flags if legacy else (), operation)
            self.assertEqual(call["docker_media_types"], "1" if legacy else "0", operation)
            self.assertFalse(skip_tlog.intersection(args), operation)
        self.assertCountEqual(seen, expected)

    def test_failures_stop_promotion(self):
        for failure in ("verify-source", "scan", "copy", "sign", "verify-cyclonedx"):
            with self.subTest(failure=failure):
                trace = self.sandbox / failure
                trace.mkdir()
                self.finish(self.start("process", trace=trace, FAKE_FAILURE=failure), success=False)
                calls = self.calls(trace)
                copies = [c["args"] for c in calls if c["args"][:2] == ["image", "copy"]]
                self.assertFalse(any(a[-1] == MIRRORS[0] + ":13" for a in copies))
                if failure == "verify-source":
                    self.assertFalse(copies)

    def test_rejects_wrong_destination_digest(self):
        self.finish(self.start("process", FAKE_WRONG_COPY="1"), success=False)
        self.assertFalse(any(c["args"][0] == "sign" for c in self.calls()))

    def test_second_mirror_failure_keeps_all_version_tags_unchanged(self):
        self.finish(self.start(
            "process", MIRRORS, FAKE_FAILURE="verify-cyclonedx", FAKE_FAILURE_IMAGE=MIRRORS[1],
        ), success=False)
        copies = [c["args"][-1] for c in self.calls() if c["args"][:2] == ["image", "copy"]]
        self.assertEqual(copies, [repo + "@" + INDEX for repo in MIRRORS])

    def test_verify_rejects_a_tag_that_moves_during_verification(self):
        self.finish(self.start("verify", MIRRORS, FAKE_MOVING_TAG=MIRRORS[1] + ":13"), success=False)

    def test_empty_verify_key_uses_debian_13_public_key(self):
        self.finish(self.start("verify", verify_key=""), success=True)
        self.assertEqual(self.keys_used("verify", "verify-attestation"), {self.default_pub})

    def test_verify_accepts_signed_documents_and_propagates_cli_failures(self):
        self.finish(self.start("verify"), success=True)
        verified = {
            (a[-1], a[a.index("--type") + 1])
            for a in self.cosign_commands() if a[0] == "verify-attestation"
        }
        self.assertEqual(verified, {
            (MIRRORS[0] + "@" + child, kind)
            for child in PLATFORMS.values() for kind in ("spdxjson", "cyclonedx")
        })
        for failure in ("verify-signature", "verify-spdxjson", "verify-cyclonedx"):
            with self.subTest(failure=failure):
                self.finish(self.start("verify", FAKE_FAILURE=failure), success=False)

    def test_verify_rejects_malformed_signed_predicates(self):
        for kind, defect in (
            ("spdxjson", "string-predicate"), ("spdxjson", "wrong-subject"),
            ("cyclonedx", "wrong-type"), ("cyclonedx", "empty-inventory"),
        ):
            with self.subTest(kind=kind, defect=defect):
                self.finish(self.start("verify", FAKE_BAD_PAYLOAD=f"{kind}:{defect}"), success=False)

    def test_concurrent_runs_keep_scan_outputs_private_and_clean_up(self):
        other = self.sandbox / "second"
        other.mkdir()
        processes = [self.start("process", trace=trace) for trace in (self.trace, other)]
        for process in processes:
            self.finish(process, success=True)
        paths = []
        for trace in (self.trace, other):
            outputs = {
                self.work / arg.split("=", 1)[1] for c in self.calls(trace)
                if c["tool"] == "syft" for arg in c["args"] if "=" in arg
            }
            self.assertTrue(outputs)
            self.assertFalse(any(path.exists() for path in outputs))
            paths.append(outputs)
        self.assertTrue(paths[0].isdisjoint(paths[1]))


if __name__ == "__main__":
    unittest.main()
