# SPDX-License-Identifier: Apache-2.0
# Copyright (c) Atho contributors

from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = REPO_ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))
SPEC = importlib.util.spec_from_file_location(
    "checksum_and_sign", SCRIPTS / "checksum_and_sign.py"
)
assert SPEC is not None and SPEC.loader is not None
CHECKSUM_AND_SIGN = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECKSUM_AND_SIGN)


class ChecksumAndSignTests(unittest.TestCase):
    def test_hardlinked_release_secret_is_never_included_in_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = root / "offline-secret.json"
            secret.write_bytes(b"synthetic-secret-not-a-real-key")
            artifact = root / "athod"
            artifact.hardlink_to(secret)
            args = CHECKSUM_AND_SIGN.parse_args([
                "sign", "--base-dir", str(root), "--output", str(root / "manifest.json"),
                "--signature", str(root / "signature.json"), "--secret-key", str(secret), "athod",
            ])
            with mock.patch.object(CHECKSUM_AND_SIGN, "validate_release_source", return_value="a" * 40), mock.patch.object(CHECKSUM_AND_SIGN, "run_signer") as signer:
                with self.assertRaises(CHECKSUM_AND_SIGN.ReleaseSigningError):
                    CHECKSUM_AND_SIGN.create_and_sign(args)
                signer.assert_not_called()
            self.assertFalse((root / "manifest.json").exists())

    def test_complete_inventory_fails_before_manifest_or_signature_when_binary_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            args = CHECKSUM_AND_SIGN.parse_args([
                "sign", "--all-binaries", "--base-dir", str(root),
                "--output", str(root / "manifest.json"),
                "--signature", str(root / "signature.json"),
                "--secret-key", str(root / "offline-secret.json"),
            ])
            with mock.patch.object(CHECKSUM_AND_SIGN, "validate_release_source", return_value="a" * 40), mock.patch.object(CHECKSUM_AND_SIGN, "run_signer") as signer:
                with self.assertRaises(CHECKSUM_AND_SIGN.release_checksums.ChecksumError):
                    CHECKSUM_AND_SIGN.create_and_sign(args)
                signer.assert_not_called()
            self.assertFalse((root / "manifest.json").exists())
            self.assertFalse((root / "signature.json").exists())

    def test_default_release_tag_matches_workspace_version(self) -> None:
        version = CHECKSUM_AND_SIGN.workspace_version()
        self.assertEqual(CHECKSUM_AND_SIGN.checked_release_tag(None), f"v{version}")

    def test_release_tag_mismatch_fails_closed(self) -> None:
        with self.assertRaises(CHECKSUM_AND_SIGN.ReleaseSigningError):
            CHECKSUM_AND_SIGN.checked_release_tag("v999.0.0")

    def test_explicit_missing_signer_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            missing = Path(temporary) / "missing-atho-release"
            with self.assertRaises(CHECKSUM_AND_SIGN.ReleaseSigningError):
                CHECKSUM_AND_SIGN.signer_command(missing)

    def test_verification_requires_full_sha3_384_fingerprint(self) -> None:
        args = CHECKSUM_AND_SIGN.parse_args(
            [
                "verify",
                "ATHO_CHECKSUMS.json",
                "--signature",
                "ATHO_CHECKSUMS.json.falcon.json",
                "--public-key",
                "ATHO_RELEASE_FALCON_PUBLIC_KEY.json",
                "--expected-fingerprint",
                "abcd",
            ]
        )
        with self.assertRaises(CHECKSUM_AND_SIGN.ReleaseSigningError):
            CHECKSUM_AND_SIGN.verify_release(args)

    def test_signed_manifest_requires_source_commit(self) -> None:
        with self.assertRaises(CHECKSUM_AND_SIGN.ReleaseSigningError):
            CHECKSUM_AND_SIGN.validate_signed_manifest_metadata(
                {"release_tag": "v1.0.0"}
            )
        CHECKSUM_AND_SIGN.validate_signed_manifest_metadata(
            {"release_tag": "v1.0.0", "source_commit": "a" * 40}
        )

    def test_release_source_must_be_clean_signed_tag_at_head(self) -> None:
        commit = "a" * 40
        with mock.patch.object(
            CHECKSUM_AND_SIGN,
            "git_output",
            side_effect=["", "tag", "", commit, commit],
        ):
            self.assertEqual(
                CHECKSUM_AND_SIGN.validate_release_source("v1.0.0"), commit
            )

        with mock.patch.object(
            CHECKSUM_AND_SIGN,
            "git_output",
            return_value=" M Cargo.toml",
        ):
            with self.assertRaises(CHECKSUM_AND_SIGN.ReleaseSigningError):
                CHECKSUM_AND_SIGN.validate_release_source("v1.0.0")


if __name__ == "__main__":
    unittest.main()
