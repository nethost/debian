import json
import os
from pathlib import Path
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

from fake_cli import (
    BASE_INDEX, BASE_SOURCE, BASE_UPSTREAM, INDEX, NEXT_INDEX, NEXT_UPSTREAM, PLATFORMS, SOURCE, UPSTREAM, digest,
    predicate_path, save_manifest, seed_release, state_path, tag_path,
)


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from images import SLIM_REPOSITORY, SLIM_UPSTREAM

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
        shutil.copy2(ROOT / "tests/fake_cli.py", self.work / "scripts/fake_cli.py")
        # Isolate external Debian package downloads; exercise the real publisher and state.
        with (self.work / "scripts/tini_image.py").open("a") as builder:
            builder.write("\nfrom fake_cli import build_image\n")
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
        self.registry = self.sandbox / "registry"
        self.registry.mkdir()
        self.state = self.sandbox / "release-state"
        for index in (UPSTREAM, NEXT_UPSTREAM):
            save_manifest(self.registry, SOURCE + "13", index)
        save_manifest(self.registry, BASE_SOURCE + "13", BASE_UPSTREAM)
        tag_path(self.registry, BASE_SOURCE + "13:latest").write_text(BASE_UPSTREAM)
        self.latest = tag_path(self.registry, SOURCE + "13:latest")
        self.latest.write_text(UPSTREAM)

    def start(self, target, mirrors=MIRRORS[:1], trace=None, signing_key=None,
              verify_key=None, versions=None, expected=None, make_args=(), **overrides):
        env = {
            **os.environ,
            "PATH": str(self.bin) + os.pathsep + os.environ["PATH"],
            "TMPDIR": str(self.sandbox),
            "FAKE_REGISTRY_DIR": str(self.registry),
            "FAKE_CLI_DIR": str(trace or self.trace),
            "COSIGN_PASSWORD": "test-passphrase",
            **overrides,
        }
        for name in ("VERSIONS", "EXPECTED_DIGEST", "MAKEFLAGS", "MAKEOVERRIDES", "MFLAGS"):
            env.pop(name, None)
        key_args = []
        if signing_key is not None:
            key_args.append(f"COSIGN_KEY={signing_key}")
        if verify_key is not None:
            key_args.append(f"VERIFY_KEY={verify_key}")
        if versions is not None:
            key_args.append(f"VERSIONS={versions}")
        if expected is not None:
            key_args.append(f"EXPECTED_DIGEST={expected}")
        return subprocess.Popen(
            [
                "make", *([target] if target else []), f"PYTHON={sys.executable}",
                f"RELEASE_STATE_DIR={self.state}",
                f"DST_REGISTRIES={' '.join(mirrors)}",
                *key_args, *make_args,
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
        log = (trace or self.trace) / "calls.jsonl"
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []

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
        state = json.loads((self.state / "debian-13.json").read_text())
        self.assertEqual((state["upstream_digest"], state["digest"]), (UPSTREAM, INDEX))
        self.assertNotEqual(UPSTREAM, INDEX)
        self.assertEqual(len(source_checks), 1)
        checked_at, source_args = source_checks[0]
        self.assertIn(source + "@" + UPSTREAM, source_args)
        self.assertIn("https://accounts.google.com", source_args)
        self.assertIn("keyless@distroless.iam.gserviceaccount.com", source_args)
        source_digests = [
            a[-1] for t, a in tools if t == "regctl" and a[:2] == ["image", "digest"]
            and a[-1].startswith(SOURCE)
        ]
        self.assertEqual(source_digests, [source + ":latest"])

        promoted_tags = [a[-1] for t, a in tools if t == "regctl"
                         and a[:2] == ["image", "copy"] and "@" not in a[-1]]
        self.assertCountEqual(promoted_tags, [mirror + ":13" for mirror in MIRRORS])

        scans = [a for t, a in tools if t == "syft"]
        self.assertEqual(len(scans), len(PLATFORMS))
        for arch, child in PLATFORMS.items():
            scan, = [a for a in scans if child in a]
            self.assertIn("linux/" + arch, scan)
            formats = {arg.split("@")[0].split("=")[0] for arg in scan if "=" in arg}
            self.assertEqual(formats, {"spdx-json", "cyclonedx-json"})

        for mirror in MIRRORS:
            locked = mirror + "@" + INDEX
            staging, = [
                i for i, (t, a) in enumerate(tools) if t == "regctl"
                and a[:2] == ["image", "copy"] and a[-2].startswith("ocidir://") and a[-2].endswith("@" + INDEX) and a[-1] == locked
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
                    attached = json.loads(predicate_path(self.registry, subject, kind).read_text())
                    self.assertIn("base-files", [p["name"] for p in attached[collection]])
            self.assertEqual(tag_path(self.registry, mirror + ":13").read_text(), INDEX)
        writes = [c for c in calls if c["tool"] == "cosign" and c["args"][0] in ("sign", "attest")]
        self.assertEqual(sum(c["args"][0] == "sign" for c in writes), len(MIRRORS))
        self.assertEqual([c for c in calls if c["password_inherited"]], writes)
        self.assertTrue(all("@" in c["args"][-1] for c in writes))
        self.assertEqual(self.keys_used("sign", "attest"), {
            Path.home() / ".config/cosign/nethost-debian/debian-13.key"
        })
        self.assertEqual(self.keys_used("verify", "verify-attestation"), {self.default_pub})

    def test_process_accepts_custom_signing_and_verification_keys(self):
        self.finish(self.start("process", signing_key=self.key, verify_key=self.pub,
                               make_args=("COSIGN_PASSWORD=test-passphrase",)), success=True)
        self.assertFalse(any(call["password_in_make_flags"] for call in self.calls()))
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

    def test_missing_tini_in_either_format_blocks_all_registry_writes(self):
        for kind in ("spdxjson", "cyclonedx"):
            with self.subTest(kind=kind):
                self.finish(self.start("process", FAKE_OMIT_TINI=kind), success=False)
                self.assertFalse(any(c["args"][:2] == ["image", "copy"] for c in self.calls()))
                self.assertFalse(self.keys_used("attest", "sign"))

    def test_source_digest_cannot_be_promoted_as_the_finished_product(self):
        self.finish(self.start("process", expected=UPSTREAM), success=False)
        self.assertFalse(any(c["args"][:2] == ["image", "copy"] for c in self.calls()))
        self.assertFalse((self.state / "debian-13.json").exists())

    def test_published_record_from_mirror_only_workflow_upgrades(self):
        self.state.mkdir()
        record = {"status": "published", "source": SOURCE + "13",
                  "destinations": MIRRORS[:1], "digest": UPSTREAM}
        path = self.state / "debian-13.json"
        path.write_text(json.dumps(record))
        self.finish(self.start("process"), success=True)
        self.assertEqual(json.loads(path.read_text())["digest"], INDEX)

    def test_second_mirror_failure_keeps_all_version_tags_unchanged(self):
        self.finish(self.start(
            "process", MIRRORS, FAKE_FAILURE="verify-cyclonedx", FAKE_FAILURE_IMAGE=MIRRORS[1],
        ), success=False)
        copies = [c["args"][-1] for c in self.calls() if c["args"][:2] == ["image", "copy"]]
        self.assertCountEqual(copies, [repo + "@" + INDEX for repo in MIRRORS])

    def test_verify_rejects_a_tag_that_moves_during_verification(self):
        for mirror in MIRRORS:
            seed_release(self.registry, mirror)
        self.finish(self.start("verify", MIRRORS, FAKE_MOVING_TAG=MIRRORS[1] + ":13"), success=False)

    def test_empty_verify_key_uses_debian_13_public_key(self):
        seed_release(self.registry, MIRRORS[0])
        self.finish(self.start("verify", verify_key=""), success=True)
        self.assertEqual(self.keys_used("verify", "verify-attestation"), {self.default_pub})

    def test_verify_accepts_signed_documents_and_propagates_cli_failures(self):
        seed_release(self.registry, MIRRORS[0])
        self.finish(self.start("verify"), success=True)
        self.assertFalse(any(call["password_inherited"] for call in self.calls()))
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
        seed_release(self.registry, MIRRORS[0])
        for kind, defect in (
            ("spdxjson", "string-predicate"), ("spdxjson", "wrong-subject"),
            ("cyclonedx", "wrong-type"), ("cyclonedx", "empty-inventory"),
        ):
            with self.subTest(kind=kind, defect=defect):
                self.finish(self.start("verify", FAKE_BAD_PAYLOAD=f"{kind}:{defect}"), success=False)

    def test_base_and_static_have_independent_tags_and_reject_swapped_signed_images(self):
        self.finish(self.start("process", versions="13-base", expected=BASE_INDEX), success=True)
        base_record = self.state / "debian-13-base.json"
        before = base_record.read_bytes()
        self.assertEqual(json.loads(before)["source"], BASE_SOURCE + "13")
        self.assertFalse(tag_path(self.registry, MIRRORS[0] + ":13").exists())
        self.assertIn(BASE_SOURCE + "13@" + BASE_UPSTREAM,
                      [args[-1] for args in self.cosign_commands() if "--certificate-identity" in args])
        self.finish(self.start("process"), success=True)
        self.assertEqual(base_record.read_bytes(), before)
        self.assertEqual(json.loads((self.state / "debian-13.json").read_bytes())["source"], SOURCE + "13")
        self.finish(self.start("verify", versions="13-base 13"), success=True)

        for tag, other_index in (("13-base", INDEX), ("13", BASE_INDEX)):
            with self.subTest(tag=tag):
                tag_path(self.registry, MIRRORS[0] + ":" + tag).write_text(other_index)
                self.finish(self.start("verify", versions=tag, expected=other_index), success=False)

    def test_static_scan_rejects_glibc_before_writing_to_any_registry(self):
        self.finish(self.start("prepare", expected=INDEX), success=True)
        state_path(self.registry, "glibc", PLATFORMS["amd64"]).touch()
        self.finish(self.start("process", expected=INDEX), success=False)
        self.assertFalse(self.keys_used("sign", "attest"))
        self.assertFalse(any(c["args"][:2] == ["image", "copy"] for c in self.calls()))

    def test_static_does_not_resume_old_base_as_static_or_publish_a_legacy_pin(self):
        self.finish(self.start("process", versions="13-base"), success=True)
        old = json.loads((self.state / "debian-13-base.json").read_bytes())
        old_tag = tag_path(self.registry, MIRRORS[0] + ":13")
        old_tag.write_text(BASE_INDEX)
        runtime = self.state / "debian-13.json"
        runtime.write_text(json.dumps({**old, "status": "pending"}))
        self.finish(self.start("process", expected=BASE_INDEX), success=False)
        self.assertEqual(old_tag.read_text(), BASE_INDEX)
        runtime.write_text(json.dumps(old))
        prior_calls = self.calls()
        self.finish(self.start("verify"), success=False)
        self.assertEqual(self.calls(), prior_calls)
        self.finish(self.start("process", expected=BASE_INDEX), success=False)
        self.assertEqual(old_tag.read_text(), BASE_INDEX)
        self.finish(self.start("process", expected=INDEX), success=True)
        self.assertEqual(tag_path(self.registry, MIRRORS[0] + ":13-base").read_text(), BASE_INDEX)
        self.assertEqual(tag_path(self.registry, MIRRORS[0] + ":13").read_text(), INDEX)

    def test_slim_uses_pinned_debian_and_independent_retry_and_tags(self):
        slim_index = digest("debian-slim tini " + SLIM_UPSTREAM)
        save_manifest(self.registry, SLIM_REPOSITORY, SLIM_UPSTREAM)
        self.finish(self.start("process"), success=True)
        runtime_state = self.state / "debian-13.json"
        before = runtime_state.read_bytes()
        trace = self.sandbox / "slim"
        trace.mkdir()
        self.finish(self.start("process", versions="13-slim", trace=trace, FAKE_FAILURE="promote"), success=False)
        record = json.loads((self.state / "debian-13-slim.json").read_bytes())
        self.assertEqual((record["status"], record["source"], record["upstream_digest"], record["digest"]),
                         ("pending", SLIM_REPOSITORY, SLIM_UPSTREAM, slim_index))
        self.finish(self.start("process", versions="13-slim", expected=slim_index,
                               trace=trace, FORBID_FIXTURE_BUILD="1"), success=True)
        self.finish(self.start("verify", versions="13-slim", expected=slim_index, trace=trace), success=True)
        self.assertEqual(tag_path(self.registry, MIRRORS[0] + ":13").read_text(), INDEX)
        self.assertEqual(tag_path(self.registry, MIRRORS[0] + ":13-slim").read_text(), slim_index)
        self.assertEqual(runtime_state.read_bytes(), before)
        calls = [c["args"] for c in self.calls(trace)]
        self.assertIn(["image", "digest", SLIM_REPOSITORY + "@" + SLIM_UPSTREAM], calls)
        self.assertFalse(any("--certificate-identity" in call or ":latest" in call[-1] for call in calls))
        tags = {a[-1] for a in calls if a[:2] == ["image", "copy"] and "@" not in a[-1]}
        self.assertEqual(tags, {MIRRORS[0] + ":13-slim"})
        # Even a correctly signed production image cannot pass as a development image.
        tag_path(self.registry, MIRRORS[0] + ":13-slim").write_text(INDEX)
        self.finish(self.start("verify", versions="13-slim", expected=INDEX), success=False)

    def test_prepare_slim_then_publish_the_tested_artifact(self):
        save_manifest(self.registry, SLIM_REPOSITORY, SLIM_UPSTREAM)
        self.finish(self.start("prepare", versions="13-slim", signing_key=""), success=True)
        record_path = self.state / "debian-13-slim.json"
        record = json.loads(record_path.read_bytes())
        self.assertEqual(record["status"], "pending")
        self.assertFalse(self.keys_used("sign", "attest"))
        self.assertFalse(any(c["args"][:2] == ["image", "copy"] for c in self.calls()))
        self.finish(self.start("process", versions="13-slim", expected=record["digest"],
                               FORBID_FIXTURE_BUILD="1"), success=True)
        completed = record_path.read_bytes()
        self.assertEqual(json.loads(completed)["status"], "published")
        self.finish(self.start("prepare", versions="13-slim", expected=record["digest"],
                               FORBID_FIXTURE_BUILD="1"), success=True)
        self.assertEqual(record_path.read_bytes(), completed)

    def test_missing_development_compiler_blocks_all_registry_writes(self):
        save_manifest(self.registry, SLIM_REPOSITORY, SLIM_UPSTREAM)
        for kind in ("spdxjson", "cyclonedx"):
            with self.subTest(kind=kind):
                self.finish(self.start("process", versions="13-slim", FAKE_OMIT_SLIM_TOOL=kind + ":g++"),
                            success=False)
                self.assertFalse(self.keys_used("sign", "attest"))
                self.assertFalse(any(c["args"][:2] == ["image", "copy"] for c in self.calls()))

    def test_bare_make_and_archived_versions_do_not_start_a_release(self):
        self.finish(self.start(None), success=True)
        self.assertFalse(self.calls())
        for version in ("10", "11", "12"):
            with self.subTest(version=version):
                self.finish(self.start("process", versions=f"13 {version}"), success=False)
                self.assertFalse(self.calls())

    def test_latest_is_rejected_before_registry_access(self):
        for target in ("verify", "process"):
            with self.subTest(target=target):
                trace = self.sandbox / target
                trace.mkdir()
                self.finish(self.start(target, trace=trace, versions="latest"), success=False)
                self.assertFalse(self.calls(trace))

    def test_verify_requires_existing_signatures_and_attestations(self):
        self.finish(self.start("verify"), success=False)
        mirror = MIRRORS[0]
        save_manifest(self.registry, mirror, INDEX)
        tag_path(self.registry, mirror + ":13").write_text(INDEX)
        self.finish(self.start("verify"), success=False)
        seed_release(self.registry, mirror)
        child = next(iter(PLATFORMS.values()))
        predicate_path(self.registry, f"{mirror}@{child}", "spdxjson").unlink()
        self.finish(self.start("verify"), success=False)

    def test_retry_finishes_the_original_partial_release(self):
        for mirror in MIRRORS:
            seed_release(self.registry, mirror, NEXT_INDEX)
        self.finish(self.start(
            "process", MIRRORS, FAKE_FAILURE="promote", FAKE_FAILURE_IMAGE=MIRRORS[1] + ":13",
        ), success=False)
        tags = [tag_path(self.registry, mirror + ":13") for mirror in MIRRORS]
        self.assertEqual([p.read_text() for p in tags], [INDEX, NEXT_INDEX])

        self.latest.write_text(NEXT_UPSTREAM)
        before = len(self.calls())
        self.finish(self.start("process", MIRRORS, expected=NEXT_INDEX), success=False)
        self.assertEqual(len(self.calls()), before)
        self.finish(self.start("process", list(reversed(MIRRORS)), FORBID_FIXTURE_BUILD="1"), success=True)
        self.assertEqual([p.read_text() for p in tags], [INDEX, INDEX])

        # This other index is signed on both mirrors, but does not match the completed release.
        for path in tags:
            path.write_text(NEXT_INDEX)
        self.finish(self.start("verify", MIRRORS), success=False)
        self.finish(self.start("verify", MIRRORS, expected=INDEX), success=False)

    def test_verify_can_pin_a_digest_without_a_local_release_record(self):
        seed_release(self.registry, MIRRORS[0], NEXT_INDEX)
        self.finish(self.start("verify", expected=INDEX), success=False)
        self.finish(self.start("verify", expected=NEXT_INDEX), success=True)

    def test_pinned_retry_cannot_republish_an_obsolete_digest_after_a_new_release(self):
        tag = tag_path(self.registry, MIRRORS[0] + ":13")
        self.finish(self.start("process", FAKE_FAILURE="promote"), success=False)
        self.latest.write_text(NEXT_UPSTREAM)
        self.finish(self.start("process", expected=INDEX), success=True)
        self.assertEqual(tag.read_text(), INDEX)
        self.finish(self.start("process"), success=True)
        self.assertEqual(tag.read_text(), NEXT_INDEX)

        before = len(self.calls())
        self.finish(self.start("process", expected=INDEX), success=False)
        writes = [call for call in self.calls()[before:]
                  if call["args"][0] in ("sign", "attest") or call["args"][:2] == ["image", "copy"]]
        self.assertFalse(writes)
        self.assertEqual(tag.read_text(), NEXT_INDEX)

    def test_historical_signed_report_cannot_mask_a_missing_new_report(self):
        mirror = MIRRORS[0]
        seed_release(self.registry, mirror)
        child = next(iter(PLATFORMS.values()))
        saved = predicate_path(self.registry, f"{mirror}@{child}", "cyclonedx")
        old_report = json.loads(saved.read_text())
        old_report["components"][0]["name"] = "previous-inventory"
        saved.write_text(json.dumps(old_report) + "\n")
        self.finish(self.start("process", FAKE_DROP_ATTESTATION="cyclonedx"), success=False)
        self.assertFalse(any(c["args"][:2] == ["image", "copy"] and c["args"][-1].endswith(":13")
                             for c in self.calls()))

    def test_concurrent_processes_resolve_latest_inside_the_release_lock(self):
        self.check_contending_publishers("promote", interrupt_first=False)

    def test_in_flight_tag_write_keeps_the_lock_after_its_publisher_dies(self):
        self.check_contending_publishers("promote", interrupt_first=True)

    def test_in_flight_signature_keeps_the_lock_after_its_publisher_dies(self):
        self.check_contending_publishers("sign", interrupt_first=True)

    def test_in_flight_attestation_keeps_the_lock_after_its_publisher_dies(self):
        self.check_contending_publishers("attest", interrupt_first=True)

    def check_contending_publishers(self, operation, interrupt_first):
        other = self.sandbox / "second"
        other.mkdir()
        mirror = MIRRORS[0]
        first = self.start("process", FAKE_PAUSE_ACTION=operation)
        ready, resume = self.trace / "writer-ready", self.trace / "resume"
        second = None
        try:
            deadline = time.monotonic() + 15
            while not ready.exists():
                self.assertIsNone(first.poll(), f"first publisher exited before {operation}")
                self.assertLess(time.monotonic(), deadline, f"first publisher did not reach {operation}")
                time.sleep(0.02)
            if interrupt_first:
                # The in-flight registry writer survives its publishing parent.
                os.kill(int((self.trace / "publisher-pid").read_text()), signal.SIGKILL)
                self.assertNotEqual(first.wait(timeout=5), 0)
            second = self.start("process", trace=other)
            output = b""
            deadline = time.monotonic() + 10
            while b"Waiting for Debian 13 release lock" not in output:
                remaining = deadline - time.monotonic()
                self.assertGreater(remaining, 0, output)
                self.assertTrue(select.select([second.stdout], [], [], remaining)[0], output)
                chunk = os.read(second.stdout.fileno(), 4096)
                self.assertTrue(chunk, output)
                output += chunk
            self.assertFalse(self.calls(other))
            self.latest.write_text(NEXT_UPSTREAM)
        finally:
            resume.touch()
            try:
                self.finish(first, success=not interrupt_first)
            finally:
                if second is not None:
                    self.finish(second, success=True)
        # A completed first release permits the next upstream digest; an interrupted one resumes A.
        expected = INDEX if interrupt_first else NEXT_INDEX
        self.assertEqual(tag_path(self.registry, mirror + ":13").read_text(), expected)
        directories = []
        for trace in (self.trace, other):
            paths = {Path(arg.split("=", 1)[1]) for c in self.calls(trace) if c["tool"] == "syft"
                     for arg in c["args"] if "=" in arg}
            self.assertTrue(paths)
            if trace == other or not interrupt_first or operation == "promote":
                self.assertFalse(any(path.exists() for path in paths))
            directories.append({path.parent for path in paths})
        self.assertTrue(directories[0].isdisjoint(directories[1]))


if __name__ == "__main__":
    unittest.main()
