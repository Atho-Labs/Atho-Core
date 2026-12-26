# SPDX-License-Identifier: Apache-2.0
# Copyright (c) Atho contributors

from __future__ import annotations

import subprocess
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = REPO_ROOT / "scripts" / "release_checksums.py"
SPEC = importlib.util.spec_from_file_location("release_checksums_tested", SCRIPT)
CHECKSUMS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECKSUMS)


class ReleaseChecksumTests(unittest.TestCase):
    def test_manifest_reads_are_bounded_before_json_decoding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp).resolve() / "manifest.json"
            encoded = b'{"a":1}'
            manifest.write_bytes(encoded)
            with patch.object(CHECKSUMS, "MAX_MANIFEST_BYTES", len(encoded)):
                self.assertEqual(CHECKSUMS.load_manifest(manifest), {"a": 1})
                manifest.write_bytes(encoded + b" ")
                with self.assertRaises(CHECKSUMS.ChecksumError):
                    CHECKSUMS.load_manifest(manifest)
            manifest.write_bytes(b"\xff")
            with self.assertRaises(CHECKSUMS.ChecksumError):
                CHECKSUMS.load_manifest(manifest)

    def test_duplicate_json_keys_are_not_silently_reinterpreted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp).resolve() / "manifest.json"
            manifest.write_text('{"schema":"first","schema":"second"}')
            with self.assertRaises(CHECKSUMS.ChecksumError):
                CHECKSUMS.load_manifest(manifest)

    def test_manifest_rejects_ambiguous_paths_sizes_and_digests(self) -> None:
        entry = {"path": "athod", "size_bytes": 1, "sha256": "a" * 64}
        base = {"schema": CHECKSUMS.SCHEMA, "algorithm": "sha256", "release_tag": "v1.0.0"}
        for path in ["../athod", "a/../athod", "./athod", "a//athod", "a/", "/athod", "C:athod", "athod:stream", "a\\athod", "a\nathod"]:
            with self.subTest(path=path), self.assertRaises(CHECKSUMS.ChecksumError):
                CHECKSUMS.validate_manifest_shape({**base, "files": [{**entry, "path": path}]})
        for update in [{"size_bytes": True}, {"size_bytes": -1}, {"sha256": "g" * 64}, {"sha256": "a" * 63}]:
            with self.subTest(update=update), self.assertRaises(CHECKSUMS.ChecksumError):
                CHECKSUMS.validate_manifest_shape({**base, "files": [{**entry, **update}]})
        with self.assertRaises(CHECKSUMS.ChecksumError):
            CHECKSUMS.validate_manifest_shape({**base, "files": [entry, entry]})

    def test_symlink_files_and_directories_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "athod").write_bytes(b"binary")
            (root / "alias").symlink_to(root / "athod")
            (root / "diralias").symlink_to(root, target_is_directory=True)
            with self.assertRaises(CHECKSUMS.ChecksumError):
                CHECKSUMS.build_manifest([Path("athod")], base_dir=root / "diralias", output_path=root / "manifest.json", release_tag="v1.0.0", algorithm="sha256")
            for candidate in [Path("alias"), Path("diralias/athod"), root]:
                with self.subTest(candidate=candidate), self.assertRaises(CHECKSUMS.ChecksumError):
                    CHECKSUMS.build_manifest([candidate], base_dir=root, output_path=root / "manifest.json", release_tag="v1.0.0", algorithm="sha256")
            manifest = root / "manifest.json"
            manifest.write_text(json.dumps({"schema": CHECKSUMS.SCHEMA, "algorithm": "sha256", "release_tag": "v1.0.0", "files": [{"path": "alias", "size_bytes": 6, "sha256": CHECKSUMS.file_digest(root / "athod", "sha256")}]}))
            self.assertFalse(CHECKSUMS.verify_manifest(manifest, base_dir=root, show_ok=False))

    def test_complete_binary_inventory_fails_closed_when_one_is_missing(self) -> None:
        names = CHECKSUMS.workspace_binary_names(REPO_ROOT)
        self.assertIn("atho-snapshot", names)
        self.assertIn("atho-pool", names)
        self.assertIn("atho-seeder", names)
        self.assertIn("atho-setup", names)
        self.assertIn("atho-wallet", names)
        self.assertIn("atho-address", names)
        self.assertNotIn("atho-attack", names)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            for name in names[:-1]:
                (root / (name + (".exe" if os.name == "nt" else ""))).write_bytes(name.encode())
            result = self.run_script("create", "--all-binaries", "--base-dir", str(root), "--output", str(root / "manifest.json"), "--release-tag", "v1.0.0", cwd=root)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((root / "manifest.json").exists())
            (root / (names[-1] + (".exe" if os.name == "nt" else ""))).write_bytes(b"last")
            result = self.run_script("create", "--all-binaries", "--base-dir", str(root), "--output", str(root / "manifest.json"), "--release-tag", "v1.0.0", cwd=root)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(len(json.loads((root / "manifest.json").read_text())["files"]), len(names))

    def run_script(self, *args: str, cwd: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPT), *args],
            cwd=cwd,
            text=True,
            capture_output=True,
            check=False,
        )

    def test_create_and_verify_release_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            dist = root / "dist"
            dist.mkdir()
            (dist / "athod-linux-x86_64").write_bytes(b"node-binary\n")
            (dist / "atho-qt-linux-x86_64").write_bytes(b"wallet-binary\n")
            manifest = dist / "ATHO_CHECKSUMS.json"

            create = self.run_script(
                "create",
                "--release-tag",
                "v1.0.0",
                "--base-dir",
                str(dist),
                "--output",
                str(manifest),
                "athod-linux-x86_64",
                "atho-qt-linux-x86_64",
                cwd=dist,
            )
            self.assertEqual(create.returncode, 0, msg=create.stderr)
            self.assertIn("manifest_sha256=", create.stdout)

            verify = self.run_script("verify", str(manifest), cwd=dist)
            self.assertEqual(verify.returncode, 0, msg=verify.stderr)
            self.assertIn("checksum verification passed: 2 file(s)", verify.stdout)

    def test_mutated_release_file_fails_verification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            dist = root / "dist"
            dist.mkdir()
            artifact = dist / "athod-linux-x86_64"
            artifact.write_bytes(b"original-release-bytes\n")
            manifest = dist / "ATHO_CHECKSUMS.json"

            create = self.run_script(
                "create",
                "--release-tag",
                "v1.0.0",
                "--base-dir",
                str(dist),
                "--output",
                str(manifest),
                str(artifact),
                cwd=root,
            )
            self.assertEqual(create.returncode, 0, msg=create.stderr)

            artifact.write_bytes(b"tampered-release-bytes\n")
            verify = self.run_script("verify", str(manifest), cwd=dist)
            self.assertEqual(verify.returncode, 1)
            self.assertIn("FAIL athod-linux-x86_64", verify.stdout)
            self.assertIn("sha256 expected=", verify.stdout)
            self.assertIn("checksum verification failed: 1 file(s)", verify.stdout)

    def test_manifest_is_deterministic_for_same_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            dist = root / "dist"
            dist.mkdir()
            (dist / "b.bin").write_bytes(b"bbb")
            (dist / "a.bin").write_bytes(b"aaa")
            first = dist / "FIRST.json"
            second = dist / "SECOND.json"

            for output in (first, second):
                result = self.run_script(
                    "create",
                    "--release-tag",
                    "v1.0.0",
                    "--base-dir",
                    str(dist),
                    "--output",
                    str(output),
                    "b.bin",
                    "a.bin",
                    cwd=dist,
                )
                self.assertEqual(result.returncode, 0, msg=result.stderr)

            self.assertEqual(
                first.read_text(encoding="utf-8"),
                second.read_text(encoding="utf-8"),
            )

    def test_create_refuses_to_overwrite_existing_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            artifact = root / "artifact.bin"
            artifact.write_bytes(b"release")
            manifest = root / "ATHO_CHECKSUMS.json"
            manifest.write_text("do not replace\n", encoding="utf-8")

            create = self.run_script(
                "create",
                "--release-tag",
                "v1.0.0",
                "--base-dir",
                str(root),
                "--output",
                str(manifest),
                str(artifact),
                cwd=root,
            )
            self.assertEqual(create.returncode, 2)
            self.assertIn("refusing to overwrite existing manifest", create.stderr)
            self.assertEqual(manifest.read_text(encoding="utf-8"), "do not replace\n")


if __name__ == "__main__":
    unittest.main()
