#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Dual-profile release packaging. Private keys never enter command arguments."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import getpass
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile

import checksum_and_sign as legacy
import release_checksums as checksums
from set_version import valid_version

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TRUST = ROOT / "config/release-trust.json"
MANIFEST = "ATHO_CHECKSUMS.json"
SIGNATURES = "ATHO_CHECKSUMS.dual.json"
PUBLIC = "ATHO_RELEASE_PUBLIC.json"
SECRET = "ATHO_RELEASE_KEYS.encrypted.json"
TRUST_SCHEMA = "atho.release.trust.v1"
REQUIRED = ["Falcon-512", "SLH-DSA-SHAKE-128s"]


class ReleaseError(ValueError):
    pass


def host_platform() -> str:
    machine = platform.machine().lower()
    machine = {"amd64": "x86_64", "arm64": "aarch64"}.get(machine, machine)
    return f"{platform.system().lower()}-{machine}"


def state_root() -> Path:
    return Path(os.environ.get("XDG_STATE_HOME", str(Path.home() / ".local/state"))) / "atho-release"


def default_keys_directory() -> Path:
    return Path.home() / "Desktop" / "Atho-Release-Keys-v1"


def signing_config() -> Path:
    return Path(os.environ.get("XDG_CONFIG_HOME", str(Path.home() / ".config"))) / "atho-release" / "signing-keys.json"


def disable_core_dumps() -> None:
    # Inherited by the signer; not a substitute for locked RAM or a trusted OS.
    if os.name == "posix":
        import resource
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def check_key_directory(path: Path) -> Path:
    checksums.reject_symlinks(path.absolute())
    directory = path.resolve()
    if inside(directory, ROOT) or any((parent / ".git").exists() for parent in (directory, *directory.parents)):
        raise ReleaseError("keep private release keys outside every Git repository")
    if not directory.is_dir():
        raise ReleaseError(f"saved keys folder is unavailable: {directory}; reconnect it or use --keys-dir")
    for name in (SECRET, PUBLIC):
        candidate = directory / name
        checksums.reject_symlinks(candidate)
        if not candidate.is_file():
            raise ReleaseError(f"key file is missing: {candidate}; select the correct --keys-dir")
    if os.name == "posix" and (directory / SECRET).stat().st_mode & 0o077:
        raise ReleaseError("private key file must not be accessible to other users")
    return directory


def remember_keys(directory: Path) -> None:
    directory = check_key_directory(directory)
    fingerprint = public_fingerprint(decode(regular(directory / PUBLIC, 128 * 1024)))
    path = signing_config().absolute()
    checksums.reject_symlinks(path)
    if inside(path.resolve(), ROOT) or any((parent / ".git").exists() for parent in path.parents):
        raise ReleaseError("local signing preferences must stay outside Git repositories")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name == "posix" and path.parent.stat().st_mode & 0o022:
        raise ReleaseError("signing preferences directory must not be writable by other users")
    value = {"schema": "atho.release.signing-location.v1", "keys_directory": str(directory),
             "fingerprint_sha3_384": fingerprint}
    descriptor, temporary = tempfile.mkstemp(prefix=".signing-keys-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as output:
            output.write(encode(value))
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def selected_keys(explicit: Path | None) -> tuple[Path, str | None]:
    if explicit is not None:
        return check_key_directory(explicit), None
    path = signing_config()
    checksums.reject_symlinks(path.absolute())
    if not path.exists():
        return check_key_directory(default_keys_directory()), None
    if os.name == "posix" and path.stat().st_mode & 0o022:
        raise ReleaseError("saved signing preferences must not be writable by other users")
    config = decode(regular(path, 16 * 1024))
    if (set(config) != {"schema", "keys_directory", "fingerprint_sha3_384"}
            or config["schema"] != "atho.release.signing-location.v1"
            or not isinstance(config["keys_directory"], str)
            or not Path(config["keys_directory"]).is_absolute()
            or not isinstance(config["fingerprint_sha3_384"], str)
            or not re.fullmatch(r"[0-9a-f]{96}", config["fingerprint_sha3_384"])):
        raise ReleaseError("invalid saved signing preferences; select --keys-dir explicitly")
    return check_key_directory(Path(config["keys_directory"])), config["fingerprint_sha3_384"]


def use_keys(args: argparse.Namespace) -> None:
    remember_keys(args.directory)
    print(f"Saved signing keys folder: {args.directory.resolve()}")
    print("Future releases will use this folder and still ask for your password.")


def inside(path: Path, directory: Path) -> bool:
    return path == directory or directory in path.parents


def regular(path: Path, limit: int = checksums.MAX_MANIFEST_BYTES) -> bytes:
    checksums.reject_symlinks(path.absolute())
    if not path.is_file():
        raise ReleaseError(f"not a regular file: {path}")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ReleaseError(f"metadata exceeds size limit: {path}")
    return data


def unique_object(pairs: list[tuple[str, object]]) -> dict:
    result: dict = {}
    for key, value in pairs:
        if key in result:
            raise ReleaseError("duplicate JSON field")
        result[key] = value
    return result


def decode(data: bytes) -> dict:
    result = json.loads(data, object_pairs_hook=unique_object)
    if not isinstance(result, dict):
        raise ReleaseError("metadata must be a JSON object")
    return result


def encode(value: dict) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def publish(path: Path, data: bytes) -> None:
    checksums.reject_symlinks(path.absolute())
    # Exclusive creation: never overwrite an artifact or follow a symlink.
    with path.open("xb") as output:
        output.write(data)
        output.flush()
        os.fsync(output.fileno())


def signer(args: argparse.Namespace, operation: str, options: list[str], password: bytes | None = None) -> None:
    command = legacy.signer_command(args.signer)
    result = subprocess.run([*command, operation, *options], input=password,
                            stdin=subprocess.DEVNULL if password is None else None,
                            check=False)
    if result.returncode:
        raise ReleaseError(f"release signer could not complete {operation}; see the message above")


def passphrase(confirm: bool = False) -> bytes:
    # Fail rather than falling back to an echoed stdin password.
    import warnings
    example = "meadow-copper-orbit-velvet-harbor-73"
    if confirm:
        print("Create a unique release-key passphrase: at least 16 characters.")
        print("Recommended: six randomly selected words, or a password-manager-generated password.")
        print(f"Example of the format ONLY (DO NOT USE): {example}")
        print("Avoid names, wallet recovery words, reused passwords and predictable patterns.")
        print("Input is hidden. You can retry; Ctrl+C cancels without saving keys.", flush=True)
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        while True:
            first = getpass.getpass("New release-key passphrase: " if confirm else "Release-key passphrase: ")
            value = first.encode("utf-8")
            if not confirm:
                if not 12 <= len(value) <= 4096:
                    raise ReleaseError("existing passphrase must contain 12–4096 UTF-8 bytes")
                return value
            problem = None
            if len(first) < 16 or len(value) > 4096:
                problem = "Use at least 16 characters and no more than 4096 UTF-8 bytes."
            elif first != first.strip() or len(set(first.casefold())) < 8:
                problem = "Avoid leading/trailing spaces and overly repetitive passwords."
            elif first.casefold() == example or any(
                    len(first) % size == 0 and first == first[:size] * (len(first) // size)
                    for size in range(1, 9)):
                problem = "Do not use the displayed example or a repeating pattern."
            elif first.casefold() in {"password123456789", "abcdefghijklmnop", "1234567890123456", "atho-release-keys"}:
                problem = "Choose a unique password, not an obvious name or sequence."
            if problem:
                print(f"Please retry: {problem} No keys have been saved.", flush=True)
                continue
            if getpass.getpass("Confirm new passphrase: ") != first:
                print("Passwords do not match. Please retry. No keys have been saved.", flush=True)
                continue
            return value


def public_fingerprint(public: dict) -> str:
    expected = {"schema", "domain", "lattice_public_key_hex", "hash_public_key_hex", "fingerprint_sha3_384"}
    if set(public) != expected or public["schema"] != "atho.release.dual-public.v1" or public["domain"] != "ATHO_PACKAGE_SIG_V1":
        raise ReleaseError("unsupported public-key bundle")
    lattice = bytes.fromhex(public["lattice_public_key_hex"])
    hash_key = bytes.fromhex(public["hash_public_key_hex"])
    if len(lattice) != 897 or len(hash_key) != 32:
        raise ReleaseError("invalid release public-key length")
    digest = hashlib.sha3_384(b"ATHO_RELEASE_DUAL_KEY_V1" + lattice + hash_key).hexdigest()
    if public["fingerprint_sha3_384"] != digest:
        raise ReleaseError("invalid public-key fingerprint")
    return digest


def keygen(args: argparse.Namespace) -> None:
    checksums.reject_symlinks(args.keys_dir.absolute())
    directory = args.keys_dir.resolve()
    if inside(directory, ROOT):
        raise ReleaseError("keep private release keys outside the source repository")
    if any((parent / ".git").exists() for parent in (directory, *directory.parents)):
        raise ReleaseError("keep private release keys outside every Git repository")
    for name in (SECRET, PUBLIC):
        if (directory / name).exists() or (directory / name).is_symlink():
            raise ReleaseError(f"refusing to overwrite existing key set: {directory}")
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name == "posix" and directory.stat().st_mode & 0o077:
        raise ReleaseError("key directory must be private (chmod 700); use a dedicated folder")
    print(f"Keys will be saved in: {directory}", flush=True)
    print("Both profiles must pass an in-memory checksum signing self-test before saving.", flush=True)
    # Prevent normal core dumps in this process and its signer child. This does
    # not provide memory locking or protect against swap, root or host malware.
    disable_core_dumps()
    signer(args, "dual-keygen", ["--secret-key", str(directory / SECRET),
                                "--public-key", str(directory / PUBLIC),
                                "--self-test", "current-binary"], passphrase(True))
    print("\nSaved — both signing profiles passed verification.")
    print(f"Open keys folder: {directory.as_uri()}")
    print(f"Encrypted private keys: {directory / SECRET}")
    print(f"Public keys: {directory / PUBLIC}")
    print("Both key files are read-only. Never share the encrypted private-key file.")
    print("Keep the encrypted key file and backups offline. Publish only the public bundle.")
    try:
        remember_keys(directory)
        print("This folder is now the default for release signing. Your password is never saved.")
    except (OSError, ValueError, TypeError, KeyError) as error:
        print(f"Keys are saved, but the signing folder could not be remembered: {error}", file=sys.stderr)
        print(f"Use --keys-dir '{directory}' when signing.", file=sys.stderr)


def enroll(args: argparse.Namespace) -> None:
    public = decode(regular(args.public_key, 128 * 1024))
    fingerprint = public_fingerprint(public)
    if args.expected_fingerprint != fingerprint:
        raise ReleaseError("independently obtained fingerprint does not match")
    trust = {"schema": TRUST_SCHEMA, "minimum_sequence": 1, "keys": [public]}
    args.trust.parent.mkdir(parents=True, exist_ok=True)
    publish(args.trust, encode(trust))
    print(f"Pinned dual-profile key {fingerprint}; keep this trust file outside downloads.")


def metadata(manifest: dict) -> None:
    checksums.validate_manifest_shape(manifest)
    legacy.validate_signed_manifest_metadata(manifest)
    if not valid_version(manifest["release_tag"][1:]):
        raise ReleaseError("release tag is not a valid software version")
    if manifest.get("required_signatures") != REQUIRED:
        raise ReleaseError("manifest must require both release signatures")
    if manifest.get("channel") not in ("release", "development"):
        raise ReleaseError("invalid release channel")
    if type(manifest.get("sequence")) is not int or not 1 <= manifest["sequence"] <= 2**63 - 1:
        raise ReleaseError("invalid release sequence")
    if not re.fullmatch(r"[a-z0-9_]+-[a-z0-9_]+", str(manifest.get("platform", ""))):
        raise ReleaseError("invalid release platform")
    if not re.fullmatch(r"[0-9a-f]{96}", str(manifest.get("key_fingerprint", ""))):
        raise ReleaseError("invalid release key fingerprint")


def verify_crypto(args: argparse.Namespace, public: dict, manifest: Path, signatures: Path, temp: Path) -> None:
    public_path = temp / PUBLIC
    publish(public_path, encode(public))
    signer(args, "dual-verify", ["--public-key", str(public_path), "--manifest", str(manifest),
                                "--signature", str(signatures), "--expected-fingerprint",
                                public_fingerprint(public)])


def sign(args: argparse.Namespace) -> None:
    checksums.reject_symlinks(args.directory.absolute())
    directory = args.directory.resolve()
    keys, expected_fingerprint = selected_keys(args.keys_dir)
    if inside(keys, directory) or inside(keys, ROOT):
        raise ReleaseError("private keys must be outside the artifacts and source repository")
    public = decode(regular(keys / PUBLIC, 128 * 1024))
    fingerprint = public_fingerprint(public)
    if expected_fingerprint is not None and fingerprint != expected_fingerprint:
        raise ReleaseError("saved signing key fingerprint changed; verify the keys and explicitly use use-keys or --keys-dir")
    print(f"Signing keys: {keys}", flush=True)
    print(f"Public fingerprint: {fingerprint}", flush=True)
    tag = legacy.checked_release_tag(args.release_tag)
    commit = legacy.git_output("rev-parse", "HEAD") if args.development else legacy.validate_release_source(tag)
    for name in (MANIFEST, SIGNATURES):
        if (directory / name).exists() or (directory / name).is_symlink():
            raise ReleaseError(f"refusing to overwrite {name}; use a fresh artifact directory")
    files = checksums.iter_input_files([directory], base_dir=directory)
    for path in files:
        if any(os.path.samefile(path, keys / name) for name in (SECRET, PUBLIC)):
            raise ReleaseError("release key files cannot be included through hard links")
        if path.name in (SECRET, PUBLIC) or path.suffix in (".secret", ".seed", ".wallet", ".mnemonic"):
            raise ReleaseError(f"key/wallet material cannot be a release artifact: {path.name}")
    manifest = checksums.build_manifest(files, base_dir=directory, output_path=directory / MANIFEST,
                                       release_tag=tag, algorithm="sha256")
    manifest.update(source_commit=commit, required_signatures=REQUIRED, key_fingerprint=fingerprint,
                    sequence=args.sequence, platform=args.platform,
                    channel="development" if args.development else "release")
    metadata(manifest)
    disable_core_dumps()
    with tempfile.TemporaryDirectory(prefix="atho-release-sign-") as temporary:
        # macOS exposes its temporary root through /var -> /private/var.
        # Resolve our freshly created directory, not user-supplied artifacts;
        # artifact symlink rejection and exclusive creation remain unchanged.
        temp = Path(temporary).resolve(strict=True)
        staged = temp / MANIFEST
        detached = temp / SIGNATURES
        publish(staged, encode(manifest))
        signer(args, "dual-sign", ["--secret-key", str(keys / SECRET), "--manifest", str(staged),
                                  "--signature", str(detached)], passphrase())
        verify_crypto(args, public, staged, detached, temp)
        if not checksums.verify_manifest(staged, base_dir=directory, show_ok=True):
            raise ReleaseError("artifacts changed while signing")
        # Signature file is published last: a partially published bundle cannot verify.
        publish(directory / MANIFEST, regular(staged))
        publish(directory / SIGNATURES, regular(detached, 128 * 1024))
    print(f"Saved — signed and verified {tag} ({manifest['channel']}, {args.platform}, sequence {args.sequence})")
    print(f"Open release folder: {directory.as_uri()}")
    print(f"Checksums: {directory / MANIFEST}")
    print(f"Both signatures: {directory / SIGNATURES}")


@contextmanager
def state_lock(directory: Path):
    checksums.reject_symlinks(directory.absolute())
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    lock = directory / ".verify.lock"
    try:
        descriptor = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError as exc:
        raise ReleaseError("verification state is locked; another verifier may be running") from exc
    try:
        os.close(descriptor)
        yield
    finally:
        lock.unlink()


def record_verified(directory: Path, fingerprint: str, manifest: dict, digest: str) -> None:
    # Per-key/platform/channel state prevents an untrusted test bundle from
    # raising the production floor. Deleting local state resets its protection.
    name = f"{fingerprint}-{manifest['platform']}-{manifest['channel']}.json"
    with state_lock(directory):
        path = directory / name
        if path.exists() or path.is_symlink():
            previous = decode(regular(path, 128 * 1024))
            if set(previous) != {"sequence", "manifest_sha256"} or type(previous["sequence"]) is not int:
                raise ReleaseError("invalid verification history")
            if manifest["sequence"] < previous["sequence"]:
                raise ReleaseError("release rollback rejected")
            if manifest["sequence"] == previous["sequence"] and digest != previous["manifest_sha256"]:
                raise ReleaseError("release sequence reused with different manifest bytes")
        payload = encode({"sequence": manifest["sequence"], "manifest_sha256": digest})
        with tempfile.NamedTemporaryFile(dir=directory, prefix=".verified-", delete=False) as output:
            temporary = Path(output.name)
            try:
                output.write(payload)
                output.flush()
                os.fsync(output.fileno())
                output.close()
                os.replace(temporary, path)
            finally:
                temporary.unlink(missing_ok=True)


def verify(args: argparse.Namespace) -> None:
    checksums.reject_symlinks(args.directory.absolute())
    directory = args.directory.resolve()
    if inside(args.trust.absolute().resolve(), directory) or inside(args.state_dir.absolute().resolve(), directory):
        raise ReleaseError("trust and verification history must be outside the download directory")
    trust = decode(regular(args.trust, 128 * 1024))
    if set(trust) != {"schema", "minimum_sequence", "keys"} or trust["schema"] != TRUST_SCHEMA:
        raise ReleaseError("invalid trusted release-key configuration")
    if type(trust["minimum_sequence"]) is not int or trust["minimum_sequence"] < 1:
        raise ReleaseError("invalid trusted minimum sequence")
    if not isinstance(trust["keys"], list) or not trust["keys"]:
        raise ReleaseError("no trusted release keys configured; provision an independently authenticated public bundle first")
    trusted = {}
    for public in trust["keys"]:
        fingerprint = public_fingerprint(public)
        if fingerprint in trusted:
            raise ReleaseError("duplicate trusted release key")
        trusted[fingerprint] = public
    # Snapshot untrusted metadata once; signatures and policy/checksums examine
    # these exact bytes, never a later replacement of the downloaded manifest.
    manifest_bytes = regular(directory / MANIFEST)
    signature_bytes = regular(directory / SIGNATURES, 128 * 1024)
    manifest = decode(manifest_bytes)
    metadata(manifest)
    if manifest["channel"] == "development" and not args.allow_development:
        raise ReleaseError("development bundle rejected; use --allow-development for explicit testing")
    if manifest["platform"] != args.platform:
        raise ReleaseError("release platform does not match expected platform")
    if args.expected_version and manifest["release_tag"] != args.expected_version:
        raise ReleaseError("release version does not match expected version")
    if manifest["sequence"] < trust["minimum_sequence"]:
        raise ReleaseError("release is below the trusted minimum sequence")
    public = trusted.get(manifest["key_fingerprint"])
    if public is None:
        raise ReleaseError("release key is not trusted")
    with tempfile.TemporaryDirectory(prefix="atho-release-verify-") as temporary:
        temp = Path(temporary).resolve(strict=True)
        staged = temp / MANIFEST
        detached = temp / SIGNATURES
        publish(staged, manifest_bytes)
        publish(detached, signature_bytes)
        verify_crypto(args, public, staged, detached, temp)
        if not checksums.verify_manifest(staged, base_dir=directory, show_ok=True):
            raise ReleaseError("release artifact verification failed")
    record_verified(args.state_dir, manifest["key_fingerprint"], manifest, hashlib.sha256(manifest_bytes).hexdigest())
    print(f"VERIFIED {manifest['release_tag']} ({manifest['channel']}, {manifest['platform']}): both signatures and every listed artifact match")


def parse(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    key = commands.add_parser("keygen", help="generate dedicated encrypted dual-profile keys; use an offline machine")
    key.add_argument("--keys-dir", type=Path,
                     default=default_keys_directory(),
                     help="private output folder (default: ~/Desktop/Atho-Release-Keys-v1)")
    key.add_argument("--signer", type=Path)
    key.add_argument("--pause", action="store_true",
                     help="keep a local terminal open after Saved or Failed")
    selection = commands.add_parser("use-keys", help="remember a different existing release keys folder; never stores a password")
    selection.add_argument("directory", type=Path)
    trust = commands.add_parser("trust", help="one-time public-key enrollment with an independent fingerprint")
    trust.add_argument("--public-key", type=Path, required=True)
    trust.add_argument("--expected-fingerprint", required=True)
    trust.add_argument("--trust", type=Path, required=True, help="new trusted configuration file; never a downloaded release directory")
    signing = commands.add_parser("sign", help="checksum, dual-sign and self-verify a release directory")
    signing.add_argument("directory", type=Path)
    signing.add_argument("--keys-dir", type=Path, help="override the remembered signing folder for this release only")
    signing.add_argument("--sequence", type=int, required=True, help="strictly increasing release number; never reuse for different bytes")
    signing.add_argument("--platform", default=host_platform(), help="artifact platform, for example linux-x86_64")
    signing.add_argument("--release-tag")
    signing.add_argument("--development", action="store_true", help="explicitly mark a test bundle; skips signed-source-tag requirement")
    signing.add_argument("--signer", type=Path)
    signing.add_argument("--pause", action="store_true", help="keep the terminal open after Saved or Failed")
    verifying = commands.add_parser("verify", help="verify both signatures, checksums, platform and rollback history")
    verifying.add_argument("directory", type=Path)
    verifying.add_argument("--trust", type=Path, default=DEFAULT_TRUST)
    verifying.add_argument("--state-dir", type=Path, default=state_root())
    verifying.add_argument("--platform", default=host_platform())
    verifying.add_argument("--expected-version")
    verifying.add_argument("--allow-development", action="store_true")
    verifying.add_argument("--signer", type=Path)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse(sys.argv[1:] if argv is None else argv)
    try:
        {"keygen": keygen, "use-keys": use_keys, "trust": enroll, "sign": sign, "verify": verify}[args.command](args)
        return 0
    except (EOFError, KeyboardInterrupt):
        print("\nCancelled. Check the reported output folder; existing files were not overwritten.", file=sys.stderr)
        return 130
    except (ReleaseError, legacy.ReleaseSigningError, checksums.ChecksumError, OSError,
            ValueError, TypeError, KeyError, getpass.GetPassWarning) as error:
        prefix = "Failed" if args.command in ("keygen", "sign", "use-keys") else "release"
        print(f"{prefix}: {error}", file=sys.stderr)
        return 1
    finally:
        if getattr(args, "pause", False) and sys.stdin.isatty():
            try:
                input("\nPress Enter to close… ")
            except (EOFError, KeyboardInterrupt):
                pass


if __name__ == "__main__":
    raise SystemExit(main())
