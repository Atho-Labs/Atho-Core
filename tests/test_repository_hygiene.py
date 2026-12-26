"""Keep local wallet backups and production signing material out of source."""
from pathlib import Path
import fnmatch
import shutil
import subprocess
import unittest


ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(shutil.which("git") and (ROOT / ".git").exists(), "requires a Git checkout")
class RepositoryHygieneTests(unittest.TestCase):
    def test_sensitive_local_artifacts_are_ignored(self):
        paths = [
            ".datafile", ".datafile.backup", "operator.datafile",
            "backups/operator.datafile.backup", "nested/.datafile",
            "ATHO_RELEASE_KEYS.encrypted.json", "node-identity.json",
            "rpc.cookie", ".env", "release-private.key",
            "operator.p12", "operator.pfx", "operator.jks", "operator.keystore",
            "passwords.kdbx", "id_rsa", "id_ed25519", ".ssh/config",
            ".gnupg/private-keys-v1.d/key", ".aws/credentials", ".azure/token.json",
            ".netrc", ".npmrc", "credentials.json", "application_default_credentials.json",
            ".cargo/credentials", ".cargo/credentials.toml", "nested/.cargo/credentials",
            "service-account-production.json", "secrets.json", "secrets.toml",
            "secrets/operator.txt", "atho.conf", "wallet.json",
            "wallet-backup-2026.json", "wallet-export-mainnet.json",
            "recovery-phrase-mainnet.txt", "seed-phrase-private.txt", "mnemonic-backup.txt",
            "private-key-mainnet.json",
            "gitleaks-report.json", "secret-scan-report.json",
        ]
        result = subprocess.run(
            ["git", "check-ignore", "--no-index", "--stdin", "-z"],
            input="\0".join(paths) + "\0", cwd=ROOT, text=True,
            capture_output=True, check=True,
        )
        self.assertEqual(set(result.stdout.rstrip("\0").split("\0")), set(paths))

    def test_sensitive_artifacts_are_not_already_tracked(self):
        result = subprocess.run(
            ["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True,
        )
        patterns = (
            ".datafile", ".datafile.*", "*.datafile", "*.datafile.*", "*.wallet",
            "*.seed", "*.mnemonic", "*.secret", "*.pem", "*.key", "*.p12", "*.pfx",
            "*.jks", "*.keystore", "*.kdbx", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
            ".netrc", ".npmrc", "credentials.json", "application_default_credentials.json",
            "service-account*.json", "secrets.json", "secrets.toml", "atho.conf", "wallet.json",
            "wallet.dat", "wallet.data", "wallet.data.*", "*.cookie", "*.token",
            "ATHO_RELEASE_KEYS.encrypted.json", "ATHO_RELEASE_FALCON_SECRET_KEY.json",
            "atho-release-secret*.json", "node-identity.json", "node_identity*.json",
            "wallet-backup*.json", "wallet-export*.json", "recovery-phrase*.txt",
            "seed-phrase*.txt", "mnemonic*.txt", "private-key*",
            "gitleaks-report*", "secret-scan-report*", ".envrc",
        )
        offenders = []
        for raw in result.stdout.split(b"\0"):
            if not raw:
                continue
            path = Path(raw.decode("utf-8"))
            name = path.name
            private_env = (name == ".env" or name.startswith(".env.")) and name != ".env.example"
            private_directory = any(part in {".ssh", ".gnupg", ".aws", ".azure", "secrets"} for part in path.parts)
            cargo_credentials = '.cargo' in path.parts and name in {'credentials', 'credentials.toml'}
            if private_env or private_directory or cargo_credentials or any(fnmatch.fnmatchcase(name, p) for p in patterns):
                offenders.append(str(path))
        self.assertEqual(offenders, [], "Sensitive artifact paths must never be tracked")

    def test_public_trust_configuration_remains_versioned(self):
        result = subprocess.run(
            ["git", "ls-files", "--error-unmatch", "config/release-trust.json"],
            cwd=ROOT, text=True, capture_output=True, check=True,
        )
        self.assertEqual(result.stdout.strip(), "config/release-trust.json")


if __name__ == "__main__":
    unittest.main()
