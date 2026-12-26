#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) Atho contributors

"""Create, Falcon-sign, and verify Atho release checksum manifests.

Checksum handling stays in Python for portability. Key generation, signing, and
signature verification are delegated to the repository's Rust `atho-release`
binary so this script never implements or substitutes a Falcon algorithm.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Sequence

import release_checksums


REPO_ROOT = Path(__file__).resolve().parents[1]
WORKSPACE_VERSION_RE = re.compile(
    r'(?ms)^\[workspace\.package\]\s*.*?^version\s*=\s*"([^"]+)"'
)
FINGERPRINT_RE = re.compile(r"^[0-9a-fA-F]{96}$")
GIT_COMMIT_RE = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")
DEFAULT_SECRET_KEY = Path("ATHO_RELEASE_FALCON_SECRET_KEY.json")
DEFAULT_PUBLIC_KEY = Path("ATHO_RELEASE_FALCON_PUBLIC_KEY.json")
DEFAULT_MANIFEST = Path("dist/ATHO_CHECKSUMS.json")
DEFAULT_SIGNATURE = Path("dist/ATHO_CHECKSUMS.json.falcon.json")


class ReleaseSigningError(ValueError):
    """Raised when the release-signing workflow is unsafe or invalid."""


def workspace_version(repo_root: Path = REPO_ROOT) -> str:
    manifest_path = repo_root / "Cargo.toml"
    try:
        text = manifest_path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise ReleaseSigningError(
            "--release-tag is required when the script is used outside an Atho source tree"
        ) from exc
    match = WORKSPACE_VERSION_RE.search(text)
    if not match:
        raise ReleaseSigningError(
            f"cannot read [workspace.package] version from {manifest_path}"
        )
    return match.group(1)


def checked_release_tag(release_tag: str | None) -> str:
    version = workspace_version()
    expected = f"v{version}"
    if release_tag is None:
        return expected
    normalized = release_tag.strip()
    if normalized != expected:
        raise ReleaseSigningError(
            f"release tag {normalized!r} does not match workspace version {version!r}; "
            f"run scripts/set_version.py first or use --release-tag {expected}"
        )
    return normalized


def signer_command(explicit: Path | None) -> list[str]:
    if explicit is not None:
        candidate = explicit.resolve()
        if not candidate.is_file():
            raise ReleaseSigningError(f"Falcon signer binary does not exist: {candidate}")
        return [str(candidate)]

    configured = os.environ.get("ATHO_RELEASE_SIGNER")
    if configured:
        candidate = Path(configured).expanduser().resolve()
        if not candidate.is_file():
            raise ReleaseSigningError(
                f"ATHO_RELEASE_SIGNER does not name a file: {candidate}"
            )
        return [str(candidate)]

    executable = "atho-release.exe" if os.name == "nt" else "atho-release"
    candidates = (
        Path(__file__).resolve().parent / executable,
        REPO_ROOT / "target" / "release" / executable,
        REPO_ROOT / "target" / "debug" / executable,
    )
    for candidate in candidates:
        if candidate.is_file():
            return [str(candidate)]
    installed = shutil.which("atho-release")
    if installed:
        return [installed]
    if (REPO_ROOT / "Cargo.toml").is_file():
        return [
            "cargo",
            "run",
            "--quiet",
            "--locked",
            "-p",
            "atho-release",
            "--",
        ]
    raise ReleaseSigningError(
        "cannot find atho-release; provide its path with --signer or "
        "ATHO_RELEASE_SIGNER"
    )


def run_signer(command: Sequence[str], arguments: Sequence[str]) -> None:
    try:
        result = subprocess.run(
            [*command, *arguments],
            cwd=REPO_ROOT if (REPO_ROOT / "Cargo.toml").is_file() else None,
            text=True,
            check=False,
        )
    except OSError as exc:
        raise ReleaseSigningError(f"cannot execute Falcon release signer: {exc}") from exc
    if result.returncode != 0:
        raise ReleaseSigningError(
            f"Falcon release operation failed with exit code {result.returncode}"
        )


def git_output(*arguments: str) -> str:
    try:
        result = subprocess.run(
            ["git", *arguments],
            cwd=REPO_ROOT,
            text=True,
            capture_output=True,
            check=False,
        )
    except OSError as exc:
        raise ReleaseSigningError(f"cannot run git: {exc}") from exc
    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip() or "git command failed"
        raise ReleaseSigningError(detail)
    return result.stdout.strip()


def validate_release_source(release_tag: str) -> str:
    if git_output("status", "--porcelain", "--untracked-files=all"):
        raise ReleaseSigningError(
            "release signing requires a clean source tree; commit or remove every change first"
        )
    reference = f"refs/tags/{release_tag}"
    if git_output("cat-file", "-t", reference) != "tag":
        raise ReleaseSigningError(
            f"{release_tag} must be an annotated signed Git tag, not a lightweight tag"
        )
    git_output("verify-tag", release_tag)
    tag_commit = git_output("rev-parse", f"{reference}^{{commit}}").lower()
    head_commit = git_output("rev-parse", "HEAD").lower()
    if tag_commit != head_commit:
        raise ReleaseSigningError(
            f"signed tag {release_tag} points to {tag_commit}, but HEAD is {head_commit}"
        )
    if not GIT_COMMIT_RE.fullmatch(head_commit):
        raise ReleaseSigningError("Git returned an invalid source commit identifier")
    return head_commit


def validate_signed_manifest_metadata(manifest: dict[str, object]) -> None:
    source_commit = manifest.get("source_commit")
    if not isinstance(source_commit, str) or not GIT_COMMIT_RE.fullmatch(source_commit):
        raise ReleaseSigningError(
            "signed release manifest is missing a valid source_commit"
        )
    release_tag = manifest.get("release_tag")
    if not isinstance(release_tag, str) or not release_tag.startswith("v"):
        raise ReleaseSigningError("signed release manifest has an invalid release_tag")


def create_and_sign(args: argparse.Namespace) -> None:
    release_tag = checked_release_tag(args.release_tag)
    source_commit = validate_release_source(release_tag)
    release_checksums.reject_symlinks(args.base_dir.absolute())
    base_dir = args.base_dir.resolve()
    manifest_path = args.output.resolve()
    signature_path = args.signature.resolve()
    secret_path = args.secret_key.resolve()

    for path, label in (
        (manifest_path, "manifest output"),
        (signature_path, "signature output"),
    ):
        if path.exists():
            raise ReleaseSigningError(f"refusing to overwrite {label}: {path}")

    paths = list(args.paths)
    if args.all_binaries:
        suffix = ".exe" if os.name == "nt" else ""
        paths.extend(base_dir / (name + suffix) for name in release_checksums.workspace_binary_names(REPO_ROOT))
    selected = release_checksums.iter_input_files(paths, base_dir=base_dir)
    forbidden = {
        manifest_path: "manifest output",
        signature_path: "signature output",
        secret_path: "release secret key",
    }
    for path, label in forbidden.items():
        if path in selected or (path.exists() and any(os.path.samefile(path, candidate) for candidate in selected)):
            raise ReleaseSigningError(
                f"refusing to include the {label} in the release artifact set: {path}"
            )

    manifest = release_checksums.build_manifest(
        paths,
        base_dir=base_dir,
        output_path=manifest_path,
        release_tag=release_tag,
        algorithm=args.algorithm,
    )
    manifest["source_commit"] = source_commit
    digest = release_checksums.write_manifest(manifest, manifest_path)
    print(
        f"wrote {manifest_path} with {len(manifest['files'])} file(s); "
        f"manifest_sha256={digest}"
    )
    run_signer(
        signer_command(args.signer),
        [
            "sign",
            "--secret-key",
            str(secret_path),
            "--manifest",
            str(manifest_path),
            "--signature",
            str(signature_path),
        ],
    )


def verify_release(args: argparse.Namespace) -> bool:
    expected = args.expected_fingerprint.strip().lower()
    if not FINGERPRINT_RE.fullmatch(expected):
        raise ReleaseSigningError(
            "--expected-fingerprint must be exactly 96 hexadecimal characters"
        )
    run_signer(
        signer_command(args.signer),
        [
            "verify",
            "--public-key",
            str(args.public_key.resolve()),
            "--manifest",
            str(args.manifest.resolve()),
            "--signature",
            str(args.signature.resolve()),
            "--expected-fingerprint",
            expected,
        ],
    )
    validate_signed_manifest_metadata(release_checksums.load_manifest(args.manifest))
    base_dir = args.base_dir if args.base_dir is not None else args.manifest.parent
    return release_checksums.verify_manifest(
        args.manifest,
        base_dir=base_dir,
        show_ok=not args.quiet,
    )


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Generate a dedicated Atho Falcon release key, or create and verify "
            "Falcon-signed deterministic release checksum manifests."
        )
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    keygen = subparsers.add_parser(
        "keygen",
        help="generate a dedicated release key (run once on an offline machine)",
    )
    keygen.add_argument("--secret-key", type=Path, default=DEFAULT_SECRET_KEY)
    keygen.add_argument("--public-key", type=Path, default=DEFAULT_PUBLIC_KEY)
    keygen.add_argument("--signer", type=Path, help="path to the atho-release binary")

    sign = subparsers.add_parser(
        "sign", help="create a checksum manifest and Falcon-sign its exact bytes"
    )
    sign.add_argument(
        "paths",
        nargs="*",
        type=Path,
        help="release files or directories to include",
    )
    sign.add_argument("--secret-key", required=True, type=Path)
    sign.add_argument("--all-binaries", action="store_true", help="require every normal workspace executable before signing")
    sign.add_argument("--output", type=Path, default=DEFAULT_MANIFEST)
    sign.add_argument("--signature", type=Path, default=DEFAULT_SIGNATURE)
    sign.add_argument("--base-dir", type=Path, default=Path.cwd())
    sign.add_argument(
        "--release-tag",
        help="must equal v<workspace version>; defaults to the current workspace version",
    )
    sign.add_argument(
        "--algorithm",
        default=release_checksums.DEFAULT_ALGORITHM,
        choices=sorted(release_checksums.SUPPORTED_ALGORITHMS),
    )
    sign.add_argument("--signer", type=Path, help="path to the atho-release binary")

    verify = subparsers.add_parser(
        "verify", help="verify the pinned Falcon signer and every artifact checksum"
    )
    verify.add_argument("manifest", type=Path)
    verify.add_argument("--signature", required=True, type=Path)
    verify.add_argument("--public-key", required=True, type=Path)
    verify.add_argument(
        "--expected-fingerprint",
        required=True,
        help="SHA3-384 fingerprint obtained from an independent official channel",
    )
    verify.add_argument("--base-dir", type=Path)
    verify.add_argument("--quiet", action="store_true")
    verify.add_argument("--signer", type=Path, help="path to the atho-release binary")
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    try:
        if args.command == "keygen":
            run_signer(
                signer_command(args.signer),
                [
                    "keygen",
                    "--secret-key",
                    str(args.secret_key.resolve()),
                    "--public-key",
                    str(args.public_key.resolve()),
                ],
            )
            return 0
        if args.command == "sign":
            create_and_sign(args)
            return 0
        if args.command == "verify":
            return 0 if verify_release(args) else 1
        raise ReleaseSigningError(f"unknown command: {args.command}")
    except (ReleaseSigningError, release_checksums.ChecksumError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
