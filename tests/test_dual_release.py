# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
SPEC = importlib.util.spec_from_file_location("dual_release_tested", ROOT / "scripts/release.py")
assert SPEC and SPEC.loader
RELEASE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RELEASE)


class DualReleasePolicyTests(unittest.TestCase):
    def test_new_password_retries_short_mismatch_example_and_repetition(self):
        good = "Disposable-unit-test-only-8271"
        values = ["short", "abcd"*4, "meadow-copper-orbit-velvet-harbor-73",
                  good, "mismatched-value", good, good]
        with mock.patch.object(RELEASE.getpass, "getpass", side_effect=values) as prompt, \
                mock.patch("sys.stdout", new_callable=io.StringIO) as output:
            self.assertEqual(RELEASE.passphrase(True), good.encode())
            self.assertEqual(prompt.call_count, len(values))
            self.assertIn("DO NOT USE", output.getvalue())
            self.assertIn("Passwords do not match. Please retry.", output.getvalue())
            self.assertNotIn(good, output.getvalue())

    def test_existing_password_is_not_subject_to_new_password_policy(self):
        password = "old-password"
        with mock.patch.object(RELEASE.getpass, "getpass", return_value=password):
            self.assertEqual(RELEASE.passphrase(False), password.encode())

    def test_cancelled_password_does_not_generate_keys(self):
        with tempfile.TemporaryDirectory() as temp:
            temp = str(Path(temp).resolve())
            with mock.patch.object(RELEASE.getpass, "getpass", side_effect=KeyboardInterrupt), \
                    mock.patch.object(RELEASE, "signer") as signer, \
                    mock.patch("sys.stdout", new_callable=io.StringIO), \
                    mock.patch("sys.stderr", new_callable=io.StringIO):
                self.assertEqual(RELEASE.main(["keygen", "--keys-dir", temp]), 130)
                signer.assert_not_called()
                self.assertFalse((Path(temp).resolve()/RELEASE.SECRET).exists())

    def test_success_reports_saved_and_folder_link(self):
        with tempfile.TemporaryDirectory(prefix="atho key output ") as temp:
            temp = str(Path(temp).resolve())
            with mock.patch.object(RELEASE, "passphrase", return_value=b"test-only-password"), \
                    mock.patch.object(RELEASE, "signer"), \
                    mock.patch.object(RELEASE, "remember_keys"), \
                    mock.patch("sys.stdout", new_callable=io.StringIO) as output:
                self.assertEqual(RELEASE.main(["keygen", "--keys-dir", temp]), 0)
                self.assertIn("Saved — both signing profiles passed verification.", output.getvalue())
                self.assertIn(Path(temp).resolve().as_uri(), output.getvalue())
                self.assertNotIn("exit status", output.getvalue())

    def test_manifest_policy_rejects_weakening_and_invalid_metadata(self):
        manifest = {
            "schema": RELEASE.checksums.SCHEMA, "algorithm": "sha256", "release_tag": "v1.0.0",
            "files": [{"path": "athod", "size_bytes": 1, "sha256": "a" * 64}],
            "source_commit": "a" * 40, "required_signatures": RELEASE.REQUIRED,
            "channel": "release", "sequence": 1, "platform": "linux-x86_64", "key_fingerprint": "b" * 96,
        }
        RELEASE.metadata(manifest)
        for field, value in (
            ("required_signatures", ["Falcon-512"]), ("channel", "unknown"),
            ("sequence", True), ("sequence", 0), ("sequence", 2**63),
            ("release_tag", "v01.0.0"), ("release_tag", "v1.0.0-01"),
            ("platform", "../../escape"), ("key_fingerprint", "short"),
        ):
            with self.subTest(field=field, value=value):
                with self.assertRaises((RELEASE.ReleaseError, RELEASE.legacy.ReleaseSigningError)):
                    RELEASE.metadata({**manifest, field: value})

    def test_default_trust_has_no_test_or_generated_keys(self):
        policy = RELEASE.decode(RELEASE.DEFAULT_TRUST.read_bytes())
        self.assertEqual(policy, {"schema": RELEASE.TRUST_SCHEMA, "minimum_sequence": 1, "keys": []})

    def test_empty_trust_fails_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            args = RELEASE.parse(["verify", str(Path(temp).resolve())])
            with self.assertRaisesRegex(RELEASE.ReleaseError, "no trusted release keys"):
                RELEASE.verify(args)

    def test_duplicate_json_fields_rejected(self):
        with self.assertRaisesRegex(RELEASE.ReleaseError, "duplicate"):
            RELEASE.decode(b'{"keys": [], "keys": []}')

    def test_key_generation_inside_repository_rejected(self):
        args = RELEASE.parse(["keygen", "--keys-dir", str(ROOT / "temporary-release-keys")])
        with mock.patch.object(RELEASE, "passphrase") as password:
            with self.assertRaisesRegex(RELEASE.ReleaseError, "outside the source"):
                RELEASE.keygen(args)
            password.assert_not_called()

    def test_default_key_directory_is_dedicated_desktop_folder(self):
        self.assertEqual(RELEASE.parse(["keygen"]).keys_dir,
                         Path.home() / "Desktop" / "Atho-Release-Keys-v1")

    def test_existing_keys_rejected_before_password_prompt(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp).resolve()
            (path / RELEASE.SECRET).write_bytes(b"existing encrypted test fixture")
            with mock.patch.object(RELEASE, "passphrase") as password:
                with self.assertRaisesRegex(RELEASE.ReleaseError, "overwrite"):
                    RELEASE.keygen(RELEASE.parse(["keygen", "--keys-dir", str(path)]))
                password.assert_not_called()

    def test_other_git_checkout_rejected_before_password_prompt(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp).resolve()
            (path / ".git").mkdir()
            with mock.patch.object(RELEASE, "passphrase") as password:
                with self.assertRaisesRegex(RELEASE.ReleaseError, "every Git"):
                    RELEASE.keygen(RELEASE.parse(["keygen", "--keys-dir", str(path / "keys")]))
                password.assert_not_called()

    def test_state_rejects_rollback_and_sequence_reuse(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            manifest = {"sequence": 2, "platform": "linux-x86_64", "channel": "release"}
            RELEASE.record_verified(root, "a" * 96, manifest, "b" * 64)
            RELEASE.record_verified(root, "a" * 96, manifest, "b" * 64)
            with self.assertRaisesRegex(RELEASE.ReleaseError, "reused"):
                RELEASE.record_verified(root, "a" * 96, manifest, "c" * 64)
            with self.assertRaisesRegex(RELEASE.ReleaseError, "rollback"):
                RELEASE.record_verified(root, "a" * 96, {**manifest, "sequence": 1}, "b" * 64)
            RELEASE.record_verified(root, "a" * 96, {**manifest, "sequence": 3}, "d" * 64)

    def test_development_history_does_not_raise_release_floor(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            manifest = {"sequence": 999, "platform": "linux-x86_64", "channel": "development"}
            RELEASE.record_verified(root, "a" * 96, manifest, "b" * 64)
            RELEASE.record_verified(root, "a" * 96, {**manifest, "sequence": 1, "channel": "release"}, "c" * 64)

    def test_state_lock_fails_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            with RELEASE.state_lock(root):
                with self.assertRaisesRegex(RELEASE.ReleaseError, "locked"):
                    RELEASE.record_verified(root, "a" * 96,
                                            {"sequence": 1, "platform": "linux-x86_64", "channel": "release"}, "b" * 64)

    def test_no_overwrite_and_symlink_publication(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            path = root / "file"
            RELEASE.publish(path, b"original")
            with self.assertRaises(FileExistsError):
                RELEASE.publish(path, b"replacement")
            (root / "link").symlink_to(path)
            with self.assertRaises(RELEASE.checksums.ChecksumError):
                RELEASE.publish(root / "link", b"replacement")
            self.assertEqual(path.read_bytes(), b"original")


class SigningLocationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="atho-signing-location-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.keys = self.root / "chosen keys"
        self.keys.mkdir(mode=0o700)
        secret = self.keys / RELEASE.SECRET
        secret.write_bytes(b"opaque encrypted test fixture")
        secret.chmod(0o400)
        self.public = {"schema": "atho.release.dual-public.v1", "domain": "ATHO_PACKAGE_SIG_V1",
                       "lattice_public_key_hex": "00" * 897, "hash_public_key_hex": "00" * 32,
                       "fingerprint_sha3_384": hashlib.sha3_384(b"ATHO_RELEASE_DUAL_KEY_V1" + bytes(929)).hexdigest()}
        (self.keys / RELEASE.PUBLIC).write_bytes(RELEASE.encode(self.public))
        self.config = self.root / "preferences" / "signing-keys.json"
        patch = mock.patch.object(RELEASE, "signing_config", return_value=self.config)
        patch.start()
        self.addCleanup(patch.stop)

    def test_remembers_only_location_and_public_fingerprint(self):
        RELEASE.remember_keys(self.keys)
        value = RELEASE.decode(self.config.read_bytes())
        self.assertEqual(set(value), {"schema", "keys_directory", "fingerprint_sha3_384"})
        self.assertEqual(RELEASE.selected_keys(None), (self.keys, self.public["fingerprint_sha3_384"]))
        if os.name == "posix":
            self.assertEqual(self.config.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(b"opaque encrypted test fixture", self.config.read_bytes())

    def test_explicit_override_does_not_change_preferences(self):
        RELEASE.remember_keys(self.keys)
        original = self.config.read_bytes()
        self.assertEqual(RELEASE.selected_keys(self.keys), (self.keys, None))
        self.assertEqual(self.config.read_bytes(), original)
        self.assertIsNone(RELEASE.parse(["sign", "dist", "--sequence", "1"]).keys_dir)

    def test_missing_remembered_keys_never_falls_back(self):
        RELEASE.remember_keys(self.keys)
        # Windows requires clearing the read-only flag before deleting this fixture.
        (self.keys / RELEASE.SECRET).chmod(0o600)
        (self.keys / RELEASE.SECRET).unlink()
        with self.assertRaisesRegex(RELEASE.ReleaseError, "key file is missing"):
            RELEASE.selected_keys(None)

    def test_no_preferences_uses_desktop_default(self):
        with mock.patch.object(RELEASE, "default_keys_directory", return_value=self.keys):
            self.assertEqual(RELEASE.selected_keys(None), (self.keys, None))

    def test_corrupt_preferences_fail_closed_but_explicit_choice_works(self):
        self.config.parent.mkdir()
        self.config.write_bytes(b'{"schema": "invalid"}')
        self.config.chmod(0o600)
        with self.assertRaisesRegex(RELEASE.ReleaseError, "invalid saved"):
            RELEASE.selected_keys(None)
        self.assertEqual(RELEASE.selected_keys(self.keys), (self.keys, None))

    def test_changed_public_fingerprint_blocks_before_password(self):
        RELEASE.remember_keys(self.keys)
        changed = RELEASE.decode(self.config.read_bytes())
        changed["fingerprint_sha3_384"] = "a" * 96
        self.config.write_bytes(RELEASE.encode(changed))
        artifacts = self.root / "artifacts"
        artifacts.mkdir()
        with mock.patch.object(RELEASE, "passphrase") as password:
            with self.assertRaisesRegex(RELEASE.ReleaseError, "fingerprint changed"):
                RELEASE.sign(RELEASE.parse(["sign", str(artifacts), "--sequence", "1"]))
            password.assert_not_called()
        self.assertEqual(list(artifacts.iterdir()), [])

    def test_symlink_preferences_are_rejected(self):
        self.config.parent.mkdir()
        self.config.symlink_to(self.keys / RELEASE.PUBLIC)
        with self.assertRaises(RELEASE.checksums.ChecksumError):
            RELEASE.selected_keys(None)


@unittest.skipUnless(os.environ.get("ATHO_DUAL_RELEASE_SIGNER"), "set ATHO_DUAL_RELEASE_SIGNER for real cryptographic CLI tests")
class DualReleaseIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="atho-release-tests-")
        cls.root = Path(cls.temporary.name).resolve()
        cls.keys = cls.root / "keys"
        cls.bundle = cls.root / "bundle"
        cls.keys.mkdir()
        cls.bundle.mkdir()
        cls.binary = Path(os.environ["ATHO_DUAL_RELEASE_SIGNER"]).resolve()
        cls.password = b"temporary-test-passphrase-only"
        generated = subprocess.run([str(cls.binary), "dual-keygen", "--secret-key", str(cls.keys / RELEASE.SECRET),
                                    "--public-key", str(cls.keys / RELEASE.PUBLIC)], input=cls.password,
                                   capture_output=True, check=False)
        if generated.returncode:
            raise AssertionError(generated.stderr.decode())
        if b"Checksum signing self-test passed for both profiles" not in generated.stdout:
            raise AssertionError("key generation did not report a successful checksum self-test")
        expected_checksum = hashlib.sha256(cls.binary.read_bytes()).hexdigest().encode()
        if expected_checksum not in generated.stdout:
            raise AssertionError("key-generation test did not checksum the current binary")
        if set(path.name for path in cls.keys.iterdir()) != {RELEASE.SECRET, RELEASE.PUBLIC}:
            raise AssertionError("key-generation self-test left unexpected files")
        cls.public = RELEASE.decode((cls.keys / RELEASE.PUBLIC).read_bytes())
        cls.trust = cls.root / "trusted.json"
        cls.trust.write_bytes(RELEASE.encode({"schema": RELEASE.TRUST_SCHEMA, "minimum_sequence": 1, "keys": [cls.public]}))
        (cls.bundle / "athod").write_bytes(b"temporary synthetic release artifact, not an executable")
        args = RELEASE.parse(["sign", str(cls.bundle), "--sequence", "2",
                              "--development", "--signer", str(cls.binary)])
        with mock.patch.object(RELEASE, "signing_config", return_value=cls.root / "preferences" / "signing-keys.json"), \
                mock.patch.object(RELEASE, "passphrase", return_value=cls.password) as password:
            RELEASE.remember_keys(cls.keys)
            RELEASE.sign(args)
            password.assert_called_once_with()
        cls.manifest = (cls.bundle / RELEASE.MANIFEST).read_bytes()
        cls.signatures = (cls.bundle / RELEASE.SIGNATURES).read_bytes()

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def setUp(self):
        self.work = tempfile.TemporaryDirectory(dir=self.root)
        self.directory = Path(self.work.name)
        self.download = self.directory / "download"
        self.download.mkdir()
        for path in self.bundle.iterdir():
            (self.download / path.name).write_bytes(path.read_bytes())

    def tearDown(self):
        self.work.cleanup()

    def args(self, *extra):
        return RELEASE.parse(["verify", str(self.download), "--trust", str(self.trust),
                              "--state-dir", str(self.directory / "state"), "--signer", str(self.binary),
                              "--allow-development", *extra])

    def test_real_dual_round_trip_and_idempotent_verification(self):
        RELEASE.verify(self.args())
        RELEASE.verify(self.args())

    def test_keys_encrypted_permissions_and_no_overwrite(self):
        encoded = (self.keys / RELEASE.SECRET).read_bytes()
        self.assertNotIn(b"secret_key_hex", encoded)
        self.assertNotIn(self.password, encoded)
        if os.name == "posix":
            self.assertEqual((self.keys / RELEASE.SECRET).stat().st_mode & 0o777, 0o400)
            self.assertEqual((self.keys / RELEASE.PUBLIC).stat().st_mode & 0o777, 0o400)
        generated = subprocess.run([str(self.binary), "dual-keygen", "--secret-key", str(self.keys / RELEASE.SECRET),
                                    "--public-key", str(self.keys / RELEASE.PUBLIC)], input=self.password,
                                   capture_output=True)
        self.assertNotEqual(generated.returncode, 0)

    def test_wrong_password_and_short_password_fail_without_secret_output(self):
        for password in (b"wrong-passphrase-value", b"short"):
            with self.subTest(password_length=len(password)):
                output = self.directory / "failed-signature.json"
                result = subprocess.run([str(self.binary), "dual-sign", "--secret-key", str(self.keys / RELEASE.SECRET),
                                         "--manifest", str(self.download / RELEASE.MANIFEST), "--signature", str(output)],
                                        input=password, capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(output.exists())
                self.assertNotIn(password, result.stdout + result.stderr)

    def test_development_bundle_rejected_by_default(self):
        args = self.args()
        args.allow_development = False
        with self.assertRaisesRegex(RELEASE.ReleaseError, "development bundle"):
            RELEASE.verify(args)

    def test_artifact_tampering_missing_file_and_symlink_rejected(self):
        path = self.download / "athod"
        original = path.read_bytes()
        for kind in ("modified", "missing", "symlink"):
            with self.subTest(kind=kind):
                path.unlink(missing_ok=True)
                if kind == "modified":
                    path.write_bytes(b"altered")
                elif kind == "symlink":
                    path.symlink_to(self.bundle / "athod")
                with self.assertRaises(RELEASE.ReleaseError):
                    RELEASE.verify(self.args())
                self.assertFalse((self.directory / "state").exists())
        path.unlink(missing_ok=True)
        path.write_bytes(original)

    def test_each_signature_is_required_and_checked(self):
        original = RELEASE.decode(self.signatures)
        for field in ("lattice_signature_hex", "hash_signature_hex"):
            for kind in ("missing", "altered"):
                with self.subTest(field=field, kind=kind):
                    changed = copy.deepcopy(original)
                    if kind == "missing":
                        del changed[field]
                    else:
                        raw = bytearray.fromhex(changed[field])
                        raw[-1] ^= 1
                        changed[field] = raw.hex()
                    (self.download / RELEASE.SIGNATURES).write_bytes(RELEASE.encode(changed))
                    with self.assertRaises(RELEASE.ReleaseError):
                        RELEASE.verify(self.args())

    def test_manifest_changes_even_with_forged_digest_metadata_fail(self):
        changed = RELEASE.decode(self.manifest)
        changed["sequence"] += 1
        encoded = RELEASE.encode(changed)
        signatures = RELEASE.decode(self.signatures)
        signatures["manifest_sha3_384"] = hashlib.sha3_384(encoded).hexdigest()
        (self.download / RELEASE.MANIFEST).write_bytes(encoded)
        (self.download / RELEASE.SIGNATURES).write_bytes(RELEASE.encode(signatures))
        with self.assertRaises(RELEASE.ReleaseError):
            RELEASE.verify(self.args())

    def test_untrusted_key_platform_version_and_floor_fail(self):
        for option, value in (("--platform", "other-platform"), ("--expected-version", "v99.0.0")):
            with self.subTest(option=option):
                with self.assertRaises(RELEASE.ReleaseError):
                    RELEASE.verify(self.args(option, value))
        for kind in ("wrong-key", "minimum-sequence"):
            trust = RELEASE.decode(self.trust.read_bytes())
            if kind == "wrong-key":
                trust["keys"][0]["hash_public_key_hex"] = "01" * 32
            else:
                trust["minimum_sequence"] = 3
            path = self.directory / f"{kind}.json"
            path.write_bytes(RELEASE.encode(trust))
            with self.assertRaises(RELEASE.ReleaseError):
                RELEASE.verify(self.args("--trust", str(path)))

    def test_trust_from_download_directory_rejected(self):
        path = self.download / "trust.json"
        path.write_bytes(self.trust.read_bytes())
        with self.assertRaisesRegex(RELEASE.ReleaseError, "outside the download"):
            RELEASE.verify(self.args("--trust", str(path)))

    def test_private_key_hardlink_cannot_be_packaged(self):
        destination = self.directory / "artifacts"
        destination.mkdir()
        (destination / "innocent-name").hardlink_to(self.keys / RELEASE.SECRET)
        args = RELEASE.parse(["sign", str(destination), "--keys-dir", str(self.keys), "--sequence", "3",
                              "--development", "--signer", str(self.binary)])
        with self.assertRaisesRegex(RELEASE.ReleaseError, "hard links"):
            RELEASE.sign(args)

    def test_production_signing_preserves_signed_source_gate(self):
        destination = self.directory / "production"
        destination.mkdir()
        (destination / "athod").write_bytes(b"synthetic artifact")
        args = RELEASE.parse(["sign", str(destination), "--keys-dir", str(self.keys), "--sequence", "3",
                              "--signer", str(self.binary)])
        with mock.patch.object(RELEASE.legacy, "validate_release_source",
                               side_effect=RELEASE.legacy.ReleaseSigningError("unsigned source")) as gate:
            with mock.patch.object(RELEASE, "passphrase") as password:
                with self.assertRaises(RELEASE.legacy.ReleaseSigningError):
                    RELEASE.sign(args)
                gate.assert_called_once_with("v" + RELEASE.legacy.workspace_version())
                password.assert_not_called()
        self.assertFalse((destination / RELEASE.MANIFEST).exists())

    @unittest.skipUnless(os.name == "posix", "Unix permission check")
    def test_group_readable_secret_is_rejected(self):
        key = self.directory / RELEASE.SECRET
        key.write_bytes((self.keys / RELEASE.SECRET).read_bytes())
        key.chmod(0o640)
        result = subprocess.run([str(self.binary), "dual-sign", "--secret-key", str(key),
                                 "--manifest", str(self.download / RELEASE.MANIFEST),
                                 "--signature", str(self.directory / "forbidden-signature")],
                                input=self.password, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.directory / "forbidden-signature").exists())

    def test_one_time_enrollment_requires_fingerprint_and_no_overwrite(self):
        path = self.directory / "trust.json"
        args = RELEASE.parse(["trust", "--public-key", str(self.keys / RELEASE.PUBLIC),
                              "--expected-fingerprint", "0" * 96, "--trust", str(path)])
        with self.assertRaises(RELEASE.ReleaseError):
            RELEASE.enroll(args)
        self.assertFalse(path.exists())
        args.expected_fingerprint = self.public["fingerprint_sha3_384"]
        RELEASE.enroll(args)
        with self.assertRaises(FileExistsError):
            RELEASE.enroll(args)


if __name__ == "__main__":
    unittest.main()
