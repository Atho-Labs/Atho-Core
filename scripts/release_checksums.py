#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) Atho contributors

"""Create and verify deterministic Atho release checksum manifests."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
import tomllib
from pathlib import Path, PureWindowsPath
from typing import Any, Iterable


SCHEMA = "atho.release.checksums.v1"
DEFAULT_ALGORITHM = "sha256"
CHUNK_SIZE = 1024 * 1024
MAX_MANIFEST_BYTES = 16 * 1024 * 1024
SUPPORTED_ALGORITHMS = {
    "sha256": "sha256",
    "sha3-384": "sha3_384",
    "sha3_384": "sha3_384",
}


def workspace_binary_names(source_root: Path) -> list[str]:
    """Every normal workspace executable, excluding opt-in attack/bench tools."""
    root = tomllib.loads((source_root / "Cargo.toml").read_text(encoding="utf-8"))
    names: list[str] = []
    for member in root["workspace"]["members"]:
        package_root = source_root / member
        package = tomllib.loads((package_root / "Cargo.toml").read_text(encoding="utf-8"))
        bins = package.get("bin", [])
        features = package.get("features", {})
        enabled = set(features.get("default", []))
        pending = list(enabled)
        while pending:
            for feature in features.get(pending.pop(), []):
                if feature in features and feature not in enabled:
                    enabled.add(feature)
                    pending.append(feature)
        names.extend(target["name"] for target in bins
                     if set(target.get("required-features", [])).issubset(enabled))
        if not bins and (package_root / "src" / "main.rs").is_file():
            names.append(package["package"]["name"])
    if not names or len(names) != len(set(names)):
        raise ChecksumError("missing or duplicate workspace binary names")
    return sorted(names)


class ChecksumError(ValueError):
    """Raised when a checksum manifest cannot be created or verified."""


def canonical_algorithm(name: str) -> str:
    key = name.lower().strip()
    if key not in SUPPORTED_ALGORITHMS:
        supported = ", ".join(sorted(SUPPORTED_ALGORITHMS))
        raise ChecksumError(f"unsupported algorithm {name!r}; supported: {supported}")
    return "sha3-384" if SUPPORTED_ALGORITHMS[key] == "sha3_384" else key


def hashlib_name(name: str) -> str:
    return SUPPORTED_ALGORITHMS[canonical_algorithm(name)]


def relative_to_base(path: Path, base_dir: Path) -> str:
    try:
        relative = path.relative_to(base_dir)
    except ValueError as exc:
        raise ChecksumError(f"{path} is outside base directory {base_dir}") from exc
    if relative == Path("."):
        raise ChecksumError(f"{path} resolves to the base directory itself")
    return relative.as_posix()


def file_digest(path: Path, algorithm: str) -> str:
    return file_measurement(path, algorithm)[1]


def reject_symlinks(path: Path) -> None:
    for component in (path, *path.parents):
        if component.is_symlink():
            raise ChecksumError(f"symlinks are not release artifacts: {path}")


def file_measurement(path: Path, algorithm: str) -> tuple[int, str]:
    reject_symlinks(path)
    digest = hashlib.new(hashlib_name(algorithm))
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as handle:
        before = os.fstat(handle.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise ChecksumError(f"not a regular release file: {path}")
        size = 0
        for chunk in iter(lambda: handle.read(CHUNK_SIZE), b""):
            size += len(chunk)
            digest.update(chunk)
        after = os.fstat(handle.fileno())
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
            after.st_size, after.st_mtime_ns, after.st_ctime_ns
        ) or size != after.st_size:
            raise ChecksumError(f"release file changed while hashing: {path}")
    return size, digest.hexdigest()


def resolve_input_path(path: Path, base_dir: Path) -> Path:
    if path.is_absolute():
        reject_symlinks(path)
        return path.resolve()
    base_relative = base_dir / path
    reject_symlinks(base_relative)
    if base_relative.exists():
        return base_relative.resolve()
    reject_symlinks(path)
    return path.resolve()


def iter_input_files(paths: Iterable[Path], *, base_dir: Path) -> list[Path]:
    files: list[Path] = []
    for path in paths:
        resolved = resolve_input_path(path, base_dir)
        if not resolved.exists():
            raise ChecksumError(f"input path does not exist: {path}")
        if resolved.is_dir():
            for child in resolved.rglob("*"):
                reject_symlinks(child)
                if child.is_file():
                    files.append(child.resolve())
                elif not child.is_dir():
                    raise ChecksumError(f"not a regular release file: {child}")
        elif resolved.is_file() and not resolved.is_symlink():
            files.append(resolved)
        else:
            raise ChecksumError(f"input path is not a regular file or directory: {path}")
    return sorted(set(files), key=lambda item: item.as_posix())


def build_manifest(
    paths: Iterable[Path],
    *,
    base_dir: Path,
    output_path: Path,
    release_tag: str,
    algorithm: str,
) -> dict[str, Any]:
    algorithm = canonical_algorithm(algorithm)
    reject_symlinks(base_dir.absolute())
    base_dir = base_dir.resolve()
    output_path = output_path.resolve()
    release_tag = release_tag.strip()
    if not release_tag:
        raise ChecksumError("release tag must not be empty")
    input_files = iter_input_files(paths, base_dir=base_dir)
    if output_path in input_files:
        raise ChecksumError(
            f"refusing to include manifest output in its own checksum set: {output_path}"
        )

    entries_by_path: dict[str, dict[str, Any]] = {}
    for path in input_files:
        relative_path = relative_to_base(path, base_dir)
        if relative_path in entries_by_path:
            raise ChecksumError(f"duplicate release path in manifest: {relative_path}")
        size, digest = file_measurement(path, algorithm)
        entries_by_path[relative_path] = {
            "path": relative_path,
            "size_bytes": size,
            algorithm: digest,
        }

    if not entries_by_path:
        raise ChecksumError("no files were selected for checksum generation")

    manifest = {
        "schema": SCHEMA,
        "algorithm": algorithm,
        "release_tag": release_tag,
        "files": [entries_by_path[path] for path in sorted(entries_by_path)],
    }
    validate_manifest_shape(manifest)
    return manifest


def write_manifest(manifest: dict[str, Any], output_path: Path) -> str:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    try:
        with output_path.open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
    except FileExistsError as exc:
        raise ChecksumError(f"refusing to overwrite existing manifest: {output_path}") from exc
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def load_manifest(path: Path) -> dict[str, Any]:
    def unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ChecksumError(f"duplicate manifest JSON key: {key}")
            result[key] = value
        return result

    try:
        with path.open("rb") as handle:
            encoded = handle.read(MAX_MANIFEST_BYTES + 1)
        if len(encoded) > MAX_MANIFEST_BYTES:
            raise ChecksumError("manifest exceeds the 16 MiB metadata limit")
        loaded = json.loads(encoded.decode("utf-8"), object_pairs_hook=unique_keys)
    except FileNotFoundError as exc:
        raise ChecksumError(f"manifest does not exist: {path}") from exc
    except json.JSONDecodeError as exc:
        raise ChecksumError(f"manifest is not valid JSON: {path}: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise ChecksumError(f"manifest is not UTF-8: {path}") from exc
    if not isinstance(loaded, dict):
        raise ChecksumError("manifest root must be a JSON object")
    return loaded


def validate_manifest_shape(manifest: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
    if manifest.get("schema") != SCHEMA:
        raise ChecksumError(f"unsupported manifest schema: {manifest.get('schema')!r}")
    algorithm = canonical_algorithm(str(manifest.get("algorithm", "")))
    files = manifest.get("files")
    if not isinstance(files, list) or not files:
        raise ChecksumError("manifest must contain a non-empty files array")
    if not isinstance(manifest.get("release_tag"), str) or not manifest["release_tag"].strip():
        raise ChecksumError("manifest must contain a release tag")
    seen: set[str] = set()
    for index, entry in enumerate(files):
        if not isinstance(entry, dict):
            raise ChecksumError(f"manifest files[{index}] must be an object")
        path = entry.get("path")
        size_bytes = entry.get("size_bytes")
        digest = entry.get(algorithm)
        if (not isinstance(path, str) or not path or path.startswith("/")
            or "\\" in path or ":" in path or PureWindowsPath(path).drive
            or any(ord(char) < 32 or ord(char) == 127 for char in path)):
            raise ChecksumError(f"manifest files[{index}] has an invalid relative path")
        if any(part in {"", ".", ".."} for part in path.split("/")):
            raise ChecksumError(f"manifest files[{index}] path escapes the release root")
        if path in seen:
            raise ChecksumError(f"duplicate release path in manifest: {path}")
        seen.add(path)
        if type(size_bytes) is not int or size_bytes < 0:
            raise ChecksumError(f"manifest files[{index}] has an invalid size")
        digest_chars = hashlib.new(hashlib_name(algorithm)).digest_size * 2
        if not isinstance(digest, str) or not re.fullmatch(rf"[0-9a-f]{{{digest_chars}}}", digest):
            raise ChecksumError(f"manifest files[{index}] is missing {algorithm}")
    return algorithm, files


def verify_manifest(
    manifest_path: Path,
    *,
    base_dir: Path,
    show_ok: bool,
) -> bool:
    manifest = load_manifest(manifest_path)
    algorithm, files = validate_manifest_shape(manifest)
    reject_symlinks(base_dir.absolute())
    base_dir = base_dir.resolve()
    passed = True

    for entry in files:
        relative_path = entry["path"]
        expected_size = entry["size_bytes"]
        expected_digest = entry[algorithm]
        candidate = base_dir / relative_path
        try:
            reject_symlinks(candidate)
            path = candidate.resolve()
            relative_to_base(path, base_dir)
        except ChecksumError as exc:
            print(f"FAIL {relative_path}: {exc}")
            passed = False
            continue
        if not path.exists():
            print(f"FAIL {relative_path}: missing")
            passed = False
            continue
        if not path.is_file() or path.is_symlink():
            print(f"FAIL {relative_path}: not a regular file")
            passed = False
            continue

        actual_size, actual_digest = file_measurement(path, algorithm)
        failures: list[str] = []
        if actual_size != expected_size:
            failures.append(f"size expected={expected_size} actual={actual_size}")
        if actual_digest != expected_digest:
            failures.append(
                f"{algorithm} expected={expected_digest} actual={actual_digest}"
            )
        if failures:
            print(f"FAIL {relative_path}: {'; '.join(failures)}")
            passed = False
        elif show_ok:
            print(f"OK   {relative_path}")

    status = "passed" if passed else "failed"
    print(f"checksum verification {status}: {len(files)} file(s)")
    return passed


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Create or verify deterministic Atho release checksum manifests. "
            "Any byte changed in a release file changes its checksum."
        )
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    create = subparsers.add_parser("create", help="write a checksum manifest")
    create.add_argument(
        "paths",
        nargs="*",
        type=Path,
        help="release files or directories to include; directories are recursive",
    )
    create.add_argument(
        "--all-binaries",
        action="store_true",
        help="require every normal workspace executable in base-dir; missing files fail",
    )
    create.add_argument(
        "--source-root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="Atho source tree used to discover the complete binary inventory",
    )
    create.add_argument(
        "-o",
        "--output",
        required=True,
        type=Path,
        help="manifest output path, for example dist/ATHO_CHECKSUMS.json",
    )
    create.add_argument(
        "--base-dir",
        type=Path,
        default=Path.cwd(),
        help="directory release paths are written relative to; default: current directory",
    )
    create.add_argument(
        "--release-tag",
        required=True,
        help="signed release tag this manifest belongs to, for example v1.0.0",
    )
    create.add_argument(
        "--algorithm",
        default=DEFAULT_ALGORITHM,
        choices=sorted(SUPPORTED_ALGORITHMS),
        help=f"checksum algorithm; default: {DEFAULT_ALGORITHM}",
    )

    verify = subparsers.add_parser("verify", help="verify files against a manifest")
    verify.add_argument(
        "manifest",
        type=Path,
        help="checksum manifest path, for example ATHO_CHECKSUMS.json",
    )
    verify.add_argument(
        "--base-dir",
        type=Path,
        help="directory containing the files in the manifest; default: manifest directory",
    )
    verify.add_argument(
        "--quiet",
        action="store_true",
        help="only print failures and the final summary",
    )
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    try:
        if args.command == "create":
            paths = list(args.paths)
            if args.all_binaries:
                suffix = ".exe" if os.name == "nt" else ""
                paths.extend(args.base_dir.absolute() / (name + suffix) for name in workspace_binary_names(args.source_root))
            manifest = build_manifest(
                paths,
                base_dir=args.base_dir,
                output_path=args.output,
                release_tag=args.release_tag,
                algorithm=args.algorithm,
            )
            manifest_digest = write_manifest(manifest, args.output)
            print(
                f"wrote {args.output} with {len(manifest['files'])} file(s); "
                f"manifest_sha256={manifest_digest}"
            )
            return 0

        if args.command == "verify":
            base_dir = (
                args.base_dir if args.base_dir is not None else args.manifest.parent
            )
            verified = verify_manifest(
                args.manifest,
                base_dir=base_dir,
                show_ok=not args.quiet,
            )
            return 0 if verified else 1

        raise ChecksumError(f"unknown command: {args.command}")
    except (ChecksumError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
