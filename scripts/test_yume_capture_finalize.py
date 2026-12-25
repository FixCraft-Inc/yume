#!/usr/bin/env python3
"""Focused tests for portable, fail-closed capture finalization."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from yume_capture_finalize import (
    EXPECTED_RUNTIME_FILES,
    FinalizeError,
    finalize_capture,
)

ROOT = Path(__file__).resolve().parents[1]


class CaptureFinalizeTest(unittest.TestCase):
    @staticmethod
    def _write_checksums(directory: Path, names: list[str]) -> None:
        lines = []
        for name in names:
            digest = hashlib.sha256((directory / name).read_bytes()).hexdigest()
            lines.append(f"{digest}  {name}\n")
        (directory / "SHA256SUMS").write_text("".join(lines), encoding="utf-8")

    def _prepare(self, root: Path) -> None:
        certificate = b"public certificate"
        (root / "server.crt").write_bytes(certificate)
        environment = {
            "schema": 1,
            "arm": "normal",
            "runs": 1,
            "tls_wire_evidence": False,
            "certificate_sha256": hashlib.sha256(certificate).hexdigest(),
        }
        (root / "environment.json").write_text(json.dumps(environment))

        runtime = root / "runtime-source"
        runtime.mkdir()
        for name in EXPECTED_RUNTIME_FILES:
            path = runtime / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"fixture: {name}\n", encoding="utf-8")
        self._write_checksums(runtime, list(EXPECTED_RUNTIME_FILES))

        run = root / "run-01"
        run.mkdir()
        (run / "netlog.json").write_text("opaque fixture\n")
        (run / "sanitized.json").write_text("{}\n")
        self._write_checksums(run, ["netlog.json", "sanitized.json"])
        self._write_checksums(
            root,
            [
                "environment.json",
                "server.crt",
                "runtime-source/SHA256SUMS",
                "run-01/SHA256SUMS",
            ],
        )

    def test_complete_marker_is_last_exclusive_and_owner_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._prepare(root)
            result = finalize_capture(root)
            complete = root / "complete.json"
            self.assertEqual(result["status"], "complete")
            self.assertEqual(stat.S_IMODE(complete.stat().st_mode), 0o600)
            self.assertFalse(any(str(root) in name for name in result["runs"][0]["files"]))
            with self.assertRaises(FileExistsError):
                finalize_capture(root)

    def test_native_yume_arm_does_not_require_a_helper_hash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._prepare(root)
            environment = json.loads((root / "environment.json").read_text())
            digest = "a" * 64
            environment.update({
                "arm": "yume",
                "tls_wire_evidence": True,
                "tls_backend": "openssl-chrome151",
                "yume_binary_sha256": digest,
                "yumed_binary_sha256": "e" * 64,
                "release_bundle_sha256": "b" * 64,
                "client_config_sha256": "d" * 64,
                "server_config_sha256": "f" * 64,
                "tls_leaf_sha256": "c" * 64,
            })
            (root / "environment.json").write_text(json.dumps(environment))
            run = root / "run-01"
            (run / "netlog.json").unlink()
            (run / "sanitized.json").unlink()
            (run / "tls-wire.json").write_text("{}\n")
            (run / "behavior.json").write_text("{}\n")
            (run / "workload.json").write_text("{}\n")
            self._write_checksums(run, ["tls-wire.json", "behavior.json", "workload.json"])
            self._write_checksums(
                root,
                [
                    "environment.json",
                    "server.crt",
                    "runtime-source/SHA256SUMS",
                    "run-01/SHA256SUMS",
                ],
            )
            result = finalize_capture(root)
            self.assertEqual(result["arm"], "yume")

    def test_yume_arm_requires_both_program_hashes(self) -> None:
        for field in ("yumed_binary_sha256", "server_config_sha256"):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                self._prepare(root)
                environment = json.loads((root / "environment.json").read_text())
                environment.update({
                    "arm": "yume",
                    "tls_wire_evidence": True,
                    "tls_backend": "openssl-chrome151",
                    "yume_binary_sha256": "a" * 64,
                    "yumed_binary_sha256": "e" * 64,
                    "release_bundle_sha256": "b" * 64,
                    "client_config_sha256": "d" * 64,
                    "server_config_sha256": "f" * 64,
                    "tls_leaf_sha256": "c" * 64,
                })
                del environment[field]
                (root / "environment.json").write_text(json.dumps(environment))
                with self.assertRaisesRegex(FinalizeError, field):
                    finalize_capture(root)

    def test_yume_arm_requires_behavior_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._prepare(root)
            environment = json.loads((root / "environment.json").read_text())
            environment.update({
                "arm": "yume",
                "tls_wire_evidence": True,
                "tls_backend": "openssl-chrome151",
                "yume_binary_sha256": "a" * 64,
                "yumed_binary_sha256": "e" * 64,
                "release_bundle_sha256": "b" * 64,
                "client_config_sha256": "d" * 64,
                "server_config_sha256": "f" * 64,
                "tls_leaf_sha256": "c" * 64,
            })
            (root / "environment.json").write_text(json.dumps(environment))
            run = root / "run-01"
            (run / "netlog.json").unlink()
            (run / "sanitized.json").unlink()
            (run / "tls-wire.json").write_text("{}\n")
            (run / "workload.json").write_text("{}\n")
            self._write_checksums(run, ["tls-wire.json", "workload.json"])
            self._write_checksums(
                root,
                [
                    "environment.json",
                    "server.crt",
                    "runtime-source/SHA256SUMS",
                    "run-01/SHA256SUMS",
                ],
            )
            with self.assertRaisesRegex(
                FinalizeError, "run-01 checksum paths differ"
            ):
                finalize_capture(root)

    def test_absolute_checksum_path_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._prepare(root)
            digest = hashlib.sha256((root / "run-01/netlog.json").read_bytes()).hexdigest()
            (root / "run-01/SHA256SUMS").write_text(
                f"{digest}  {root}/run-01/netlog.json\n", encoding="utf-8"
            )
            self._write_checksums(
                root,
                [
                    "environment.json",
                    "server.crt",
                    "runtime-source/SHA256SUMS",
                    "run-01/SHA256SUMS",
                ],
            )
            with self.assertRaisesRegex(FinalizeError, "unsafe checksum path"):
                finalize_capture(root)
            self.assertFalse((root / "complete.json").exists())

    def test_payload_tamper_is_rejected_before_completion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._prepare(root)
            (root / "run-01/sanitized.json").write_text('{"changed": true}\n')
            with self.assertRaisesRegex(FinalizeError, "checksum mismatch"):
                finalize_capture(root)
            self.assertFalse((root / "complete.json").exists())

    def test_missing_runtime_input_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._prepare(root)
            (root / "runtime-source/scripts/yume_tls_wire.py").unlink()
            with self.assertRaisesRegex(FinalizeError, "cannot open capture input"):
                finalize_capture(root)
            self.assertFalse((root / "complete.json").exists())

    def test_capture_scripts_store_what_the_finalizer_requires(self) -> None:
        listed = subprocess.run(
            [sys.executable, str(ROOT / "scripts/yume_capture_finalize.py"),
             "--print-runtime-files"],
            capture_output=True, text=True, check=True, timeout=30).stdout.splitlines()
        self.assertEqual(listed, list(EXPECTED_RUNTIME_FILES))
        for name in listed:
            self.assertTrue((ROOT / name).is_file(), name)
        for arm in ("capture_chrome151_runs.sh", "capture_yume151_runs.sh"):
            text = (ROOT / "tools/cover-node" / arm).read_text(encoding="utf-8")
            self.assertIn("yume_capture_finalize.py\" --print-runtime-files", text)
            # A file the script runs from its stored copy has to be stored.
            used = set(re.findall(r"\$runtime_root/([\w./-]+\.\w+)", text))
            self.assertTrue(used)
            self.assertLessEqual(used, set(listed), arm)

    def test_environment_fifo_is_rejected_without_blocking(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "environment.json").unlink(missing_ok=True)
            os.mkfifo(root / "environment.json")
            with self.assertRaisesRegex(FinalizeError, "not regular"):
                finalize_capture(root)


if __name__ == "__main__":
    unittest.main()
