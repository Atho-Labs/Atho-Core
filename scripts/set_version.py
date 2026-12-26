#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) Atho contributors

"""Update Atho's single workspace version and release docs text."""

from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
SEMVER_RE = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)
WORKSPACE_VERSION_RE = re.compile(
    r"(?ms)(^\[workspace\.package\]\s*.*?^version\s*=\s*)\"[^\"]+\""
)
RELEASE_LINE_RE = re.compile(r"Current software version: `v[^`]+`")


def updated_text(path: Path, pattern: re.Pattern[str], replacement: str) -> str:
    original = path.read_text(encoding="utf-8")
    updated, count = pattern.subn(replacement, original, count=1)
    if count != 1:
        raise SystemExit(f"could not update version in {path}")
    return updated


def valid_version(version: str) -> bool:
    match = SEMVER_RE.fullmatch(version)
    return bool(match and (not match[4] or all(
        not part.isdigit() or part == "0" or not part.startswith("0")
        for part in match[4].split(".")
    )))


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[1] in {"-h", "--help"}:
        print("usage: python3 scripts/set_version.py <semver>", file=sys.stderr)
        return 2

    version = argv[1].strip()
    if not valid_version(version):
        print(f"invalid semantic version: {version}", file=sys.stderr)
        return 2

    # Preflight every file before writing anything. Software releases do not
    # renumber wire/storage formats, signature domains, or vendored packages.
    manifest = REPO_ROOT / "Cargo.toml"
    changes = {manifest: updated_text(
        manifest,
        WORKSPACE_VERSION_RE,
        rf'\g<1>"{version}"',
    )}
    for relative in ("README.md", "docs/README.md"):
        path = REPO_ROOT / relative
        changes[path] = updated_text(
            path,
            RELEASE_LINE_RE,
            f"Current software version: `v{version}`",
        )

    names = {
        tomllib.loads(path.read_text(encoding="utf-8"))["package"]["name"]
        for path in (REPO_ROOT / "crates").glob("atho-*/Cargo.toml")
    }
    lock_path = REPO_ROOT / "Cargo.lock"
    lock = lock_path.read_text(encoding="utf-8")
    found: set[str] = set()

    def update_package(match: re.Match[str]) -> str:
        block = match[0]
        package = tomllib.loads(block)["package"][0]
        if package["name"] not in names or "source" in package:
            return block
        found.add(package["name"])
        return re.sub(r'(?m)^version = "[^"]+"$', f'version = "{version}"', block, count=1)

    changes[lock_path] = re.sub(
        r"(?ms)^\[\[package\]\].*?(?=^\[\[package\]\]|\Z)", update_package, lock
    )
    if found != names:
        raise SystemExit("lockfile is missing workspace packages; run cargo check first")
    for path, content in changes.items():
        if path.read_text(encoding="utf-8") != content:
            path.write_text(content, encoding="utf-8")

    print(f"updated Atho workspace version to {version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
