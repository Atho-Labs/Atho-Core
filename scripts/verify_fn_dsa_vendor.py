#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import hashlib
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
VENDOR = ROOT / "vendor" / "fn-dsa"
MANIFEST = ROOT / "config" / "crypto" / "fn-dsa-v0.3.0-vendor.sha256"


def governed_files() -> set[str]:
    files = {VENDOR / "LICENSE"}
    files.update(VENDOR.rglob("Cargo.toml"))
    files.update(VENDOR.rglob("*.rs"))
    return {path.relative_to(ROOT).as_posix() for path in files if path.is_file()}


def load_manifest() -> dict[str, str]:
    entries: dict[str, str] = {}
    for line_number, raw in enumerate(MANIFEST.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(maxsplit=1)
        if len(parts) != 2 or len(parts[0]) != 64:
            raise ValueError(f"invalid FN-DSA manifest line {line_number}")
        digest, relative = parts
        if relative in entries:
            raise ValueError(f"duplicate FN-DSA manifest path: {relative}")
        entries[relative] = digest.lower()
    expected = governed_files()
    actual = set(entries)
    if actual != expected:
        missing = sorted(expected - actual)
        stale = sorted(actual - expected)
        raise ValueError(f"FN-DSA manifest file-set mismatch missing={missing} stale={stale}")
    return entries


def verify() -> list[str]:
    errors: list[str] = []
    try:
        entries = load_manifest()
    except (OSError, ValueError) as error:
        return [str(error)]
    for relative, expected in entries.items():
        actual = hashlib.sha256((ROOT / relative).read_bytes()).hexdigest()
        if actual != expected:
            errors.append(
                f"vendored FN-DSA drift: {relative} expected={expected} actual={actual}"
            )
    return errors


def main() -> int:
    errors = verify()
    if errors:
        for error in errors:
            print(error)
        return 1
    print(f"vendored FN-DSA integrity verified: {len(load_manifest())} pinned files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
