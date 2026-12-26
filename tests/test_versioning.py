# SPDX-License-Identifier: Apache-2.0
# Copyright (c) Atho contributors

from __future__ import annotations

import re
import importlib.util
import tempfile
import tomllib
import unittest
from unittest.mock import patch
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("set_version_tested", REPO_ROOT / "scripts/set_version.py")
VERSION_TOOL = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERSION_TOOL)

NUMERIC_VERSION_CONSTANT = re.compile(
    r"(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?const\s+"
    r"(?P<name>[A-Z][A-Z0-9_]*VERSION[A-Z0-9_]*|VERSION)\s*:\s*"
    r"(?:u8|u16|u32|u64|usize)\s*=\s*(?P<value>\d+)\s*;"
)
ATHO_DOMAIN_VERSION = re.compile(r"\bATHO_[A-Z0-9_]*_V(?P<value>\d+)\b")


def workspace_version() -> str:
    cargo = (REPO_ROOT / "Cargo.toml").read_text(encoding="utf-8")
    match = re.search(
        r"(?ms)^\[workspace\.package\]\s*.*?^version\s*=\s*\"([^\"]+)\"",
        cargo,
    )
    if not match:
        raise AssertionError("root Cargo.toml must define [workspace.package] version")
    return match.group(1)


class VersioningTests(unittest.TestCase):
    def test_semver_accepts_alpha_and_build_identifiers_without_ambiguous_numbers(self) -> None:
        for value in ["1.0.0", "1.0.0-alpha.1", "1.0.0-rc.2+build.17", "0.0.0", "2.10.300+001"]:
            self.assertTrue(VERSION_TOOL.valid_version(value), value)
        for value in ["01.0.0", "1.00.0", "1.0.0-01", "1.0.0-alpha..1", "1.0.0-", "1.0.0+", "1.0.0+build..1", "v1.0.0", "1١.0.0"]:
            self.assertFalse(VERSION_TOOL.valid_version(value), value)

    def test_version_update_changes_workspace_and_lock_but_not_dependencies_or_formats(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "crates/atho-example").mkdir(parents=True)
            (root / "docs").mkdir()
            (root / "Cargo.toml").write_text('[workspace.package]\nversion = "1.0.0"\n')
            (root / "crates/atho-example/Cargo.toml").write_text('[package]\nname = "atho-example"\nversion.workspace = true\n')
            lock = 'version = 4\n\n[[package]]\nname = "atho-example"\nversion = "1.0.0"\n\n[[package]]\nname = "upstream"\nversion = "7.8.9"\nsource = "registry+example"\n'
            (root / "Cargo.lock").write_text(lock)
            for relative in ["README.md", "docs/README.md"]:
                (root / relative).write_text('Current software version: `v1.0.0`\nFormat version 1\n')
            with patch.object(VERSION_TOOL, "REPO_ROOT", root):
                self.assertEqual(VERSION_TOOL.main(["set_version.py", "1.0.1-alpha.1+build.2"]), 0)
            packages = tomllib.loads((root / "Cargo.lock").read_text())["package"]
            self.assertEqual(packages[0]["version"], "1.0.1-alpha.1+build.2")
            self.assertEqual(packages[1]["version"], "7.8.9")
            self.assertIn("Format version 1", (root / "README.md").read_text())
            before = (root / "Cargo.toml").read_bytes()
            (root / "docs/README.md").write_text("missing version marker")
            with patch.object(VERSION_TOOL, "REPO_ROOT", root), self.assertRaises(SystemExit):
                VERSION_TOOL.main(["set_version.py", "1.0.2"])
            self.assertEqual((root / "Cargo.toml").read_bytes(), before)

    def test_lockfile_workspace_versions_match_release(self) -> None:
        lock = tomllib.loads((REPO_ROOT / "Cargo.lock").read_text())
        names = {tomllib.loads(path.read_text())["package"]["name"] for path in (REPO_ROOT / "crates").glob("atho-*/Cargo.toml")}
        actual = {entry["name"]: entry["version"] for entry in lock["package"] if entry["name"] in names and "source" not in entry}
        self.assertEqual(actual, {name: workspace_version() for name in names})

    def test_numeric_versions_match_frozen_format_domains(self) -> None:
        declarations: list[tuple[Path, str, int]] = []
        for path in sorted((REPO_ROOT / "crates").rglob("*.rs")):
            if "target" in path.parts:
                continue
            text = path.read_text(encoding="utf-8")
            declarations.extend(
                (path.relative_to(REPO_ROOT), match.group("name"), int(match.group("value")))
                for match in NUMERIC_VERSION_CONSTANT.finditer(text)
            )

        self.assertGreaterEqual(len(declarations), 20)
        for path, name, value in declarations:
            with self.subTest(path=path, constant=name):
                self.assertEqual(value, 1)

    def test_atho_domain_markers_match_frozen_domains(self) -> None:
        markers: list[tuple[Path, str, int]] = []
        for path in sorted((REPO_ROOT / "crates").rglob("*.rs")):
            if "target" in path.parts:
                continue
            text = path.read_text(encoding="utf-8")
            markers.extend(
                (
                    path.relative_to(REPO_ROOT),
                    match.group(0),
                    int(match.group("value")),
                )
                for match in ATHO_DOMAIN_VERSION.finditer(text)
            )

        self.assertGreaterEqual(len(markers), 20)
        compatibility_v2_markers = {
            (Path("crates/atho-wallet/src/wallet.rs"), "ATHO_WALLET_FINGERPRINT_V2"),
        }
        for path, marker, value in markers:
            with self.subTest(path=path, marker=marker):
                expected = 2 if (path, marker) in compatibility_v2_markers else 1
                self.assertEqual(value, expected)

    def test_launch_consensus_schedule_contains_only_v1(self) -> None:
        rules = (
            REPO_ROOT / "crates" / "atho-core" / "src" / "consensus" / "rules.rs"
        ).read_text(encoding="utf-8")
        self.assertIn(
            "pub const SCHEDULED_ACTIVATIONS: [ScheduledActivation; 1]", rules
        )
        self.assertNotRegex(
            rules,
            r"(?:RULESET|BLOCK|TRANSACTION)_VERSION_V(?:2|[3-9]\d*)",
        )

    def test_final_v1_formats_do_not_alias_prelaunch_files(self) -> None:
        storage = (REPO_ROOT / "crates" / "atho-storage" / "src" / "db.rs").read_text(
            encoding="utf-8"
        )
        wallet = (
            REPO_ROOT / "crates" / "atho-wallet" / "src" / "wallet" / "datafile.rs"
        ).read_text(encoding="utf-8")
        self.assertIn('const STORAGE_MAGIC: [u8; 4] = *b"ASW1";', storage)
        self.assertIn('const MAGIC: &[u8; 8] = b"ATHOWLV1";', wallet)
        self.assertIn('const LEGACY_MAGIC: &[u8; 8] = b"ATHOWLT1";', wallet)

    def test_atho_crates_inherit_workspace_package_version(self) -> None:
        for manifest in sorted((REPO_ROOT / "crates").glob("atho-*/Cargo.toml")):
            with self.subTest(manifest=manifest.relative_to(REPO_ROOT)):
                text = manifest.read_text(encoding="utf-8")
                self.assertIn("version.workspace = true", text)
                self.assertNotRegex(text, r"(?m)^version\s*=\s*\"")

    def test_release_docs_match_workspace_version(self) -> None:
        version = workspace_version()
        expected = f"Current software version: `v{version}`"
        for relative in ("README.md", "docs/README.md"):
            with self.subTest(relative=relative):
                text = (REPO_ROOT / relative).read_text(encoding="utf-8")
                self.assertIn(expected, text)

    def test_runtime_version_strings_are_not_hardcoded(self) -> None:
        hardcoded_user_agent = re.compile(r"/Atho(?:-[A-Za-z]+)?:\d+\.\d+\.\d+")
        direct_cargo_version = 'env!("CARGO_PKG_VERSION")'
        allowed_direct_reader = REPO_ROOT / "crates" / "atho-core" / "src" / "version.rs"

        for path in sorted((REPO_ROOT / "crates").rglob("*.rs")):
            if "target" in path.parts:
                continue
            text = path.read_text(encoding="utf-8")
            with self.subTest(path=path.relative_to(REPO_ROOT)):
                self.assertIsNone(hardcoded_user_agent.search(text))
                if path != allowed_direct_reader:
                    self.assertNotIn(direct_cargo_version, text)


if __name__ == "__main__":
    unittest.main()
