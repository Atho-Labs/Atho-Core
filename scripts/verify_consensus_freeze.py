#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import hashlib
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "config" / "consensus" / "monetary-cadence-freeze-v1.sha256"
EXPECTED_MONETARY_FILES = {
    "crates/atho-core/src/constants.rs",
    "crates/atho-core/src/consensus/subsidy.rs",
}


def load_manifest() -> dict[str, str]:
    entries: dict[str, str] = {}
    for line_number, raw in enumerate(MANIFEST.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 2 or len(parts[0]) != 64:
            raise ValueError(f"invalid freeze manifest line {line_number}")
        digest, relative = parts
        if relative in entries:
            raise ValueError(f"duplicate freeze manifest path: {relative}")
        entries[relative] = digest.lower()
    if not entries:
        raise ValueError("monetary freeze manifest is empty")
    if set(entries) != EXPECTED_MONETARY_FILES:
        raise ValueError("monetary freeze must pin only constants.rs and subsidy.rs")
    return entries


def verify() -> list[str]:
    entries = load_manifest()
    errors: list[str] = []
    for relative, expected in entries.items():
        path = ROOT / relative
        if not path.is_file():
            errors.append(f"missing pinned monetary-policy file: {relative}")
            continue
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != expected:
            errors.append(
                f"monetary-policy freeze drift: {relative} expected={expected} actual={actual}"
            )
    return errors


def main() -> int:
    errors = verify()
    if errors:
        for error in errors:
            print(error)
        return 1
    print(f"monetary and cadence freeze verified: {len(load_manifest())} pinned files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
