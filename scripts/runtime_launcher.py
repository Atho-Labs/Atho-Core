#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) Atho contributors

"""Atho desktop startup launcher.

This module is startup-only glue. It never proxies consensus, validation,
networking, wallet, API, explorer, or mining hot paths. The small top-level
launcher wrappers verify/build the required binaries when needed and replace
themselves with `atho-qt` in managed-local-node mode.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence


SOURCE_PATHS = (
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    "crates",
    "vendor/fn-dsa",
    "vendor/fips205",
)

RUNTIME_DIRS = ("db", "logs", "wallet", "audit", "quarantine")
BUILD_STAMP = ".atho-launch-build.stamp"
ENTRY_SCRIPT_NAMES = {
    "mainnet": "run/runmainnet.py",
    "regnet": "run/runregnet.py",
    "testnet": "run/runtestnet.py",
}
# These names are used in validation messages and dry-run output so the
# launcher can explain which wrapper is being invoked from the `run/` folder.
SUPPORTED_ENTRY_NETWORKS = frozenset(ENTRY_SCRIPT_NAMES)
RESERVED_FORWARDED_FLAGS = {
    "--network",
    "-n",
    "--local-node",
    "--embedded-node",
    "--data-dir",
}
NETWORK_TOKENS = {
    "mainnet",
    "atho-mainnet",
    "testnet",
    "atho-testnet",
    "regnet",
    "regtest",
    "atho-regnet",
}
GIB = 1024 * 1024 * 1024
LOW_MEMORY_TOTAL_LIMIT = 8 * GIB
LOW_MEMORY_AVAILABLE_LIMIT = 4 * GIB


class LauncherError(RuntimeError):
    """Raised when the launcher cannot safely build or start Atho."""


@dataclass(frozen=True)
class BuildResourcePolicy:
    """Bounded Cargo settings selected for the current build machine."""

    jobs: int
    low_memory: bool
    total_memory_bytes: int | None
    available_memory_bytes: int | None

    def summary(self) -> str:
        def render(value: int | None) -> str:
            return "unknown" if value is None else f"{value / GIB:.1f} GiB"

        mode = "low-memory release" if self.low_memory else "full Thin-LTO release"
        return (
            f"jobs={self.jobs} mode={mode} "
            f"total_ram={render(self.total_memory_bytes)} "
            f"available_ram={render(self.available_memory_bytes)}"
        )


@dataclass(frozen=True)
class LauncherConfig:
    """Resolved launcher settings for one network."""

    network: str
    repo_root: Path
    release_dir: Path
    runtime_root: Path
    cargo_bin: str
    rebuild: bool
    no_build: bool
    network_overrides_local: bool
    dry_run: bool
    forwarded_args: tuple[str, ...]

    @property
    def qt_binary(self) -> Path:
        return self.release_dir / binary_name("atho-qt")

    @property
    def node_binary(self) -> Path:
        return self.release_dir / binary_name("athod")

    @property
    def miner_binary(self) -> Path:
        return self.release_dir / binary_name("atho-mine")

    @property
    def gpu_build_stamp(self) -> Path:
        return self.release_dir / BUILD_STAMP


def binary_name(base: str) -> str:
    return f"{base}.exe" if os.name == "nt" else base


def _linux_memory_bytes() -> tuple[int | None, int | None]:
    """Reads Linux memory without adding a runtime dependency such as psutil."""
    try:
        fields: dict[str, int] = {}
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            name, _, raw_value = line.partition(":")
            parts = raw_value.strip().split()
            if parts:
                fields[name] = int(parts[0]) * 1024
        return fields.get("MemTotal"), fields.get("MemAvailable")
    except (OSError, ValueError):
        return None, None


def detected_memory_bytes() -> tuple[int | None, int | None]:
    if sys.platform.startswith("linux"):
        return _linux_memory_bytes()
    if sys.platform == "darwin":
        try:
            total = int(
                subprocess.check_output(
                    ["sysctl", "-n", "hw.memsize"], text=True
                ).strip()
            )
            return total, None
        except (OSError, ValueError, subprocess.SubprocessError):
            return None, None
    return None, None


def _positive_job_override(environment: dict[str, str]) -> int | None:
    raw = environment.get("ATHO_BUILD_JOBS") or environment.get("CARGO_BUILD_JOBS")
    if raw is None:
        return None
    try:
        jobs = int(raw)
    except ValueError as exc:
        raise LauncherError("ATHO_BUILD_JOBS/CARGO_BUILD_JOBS must be an integer") from exc
    if jobs < 1:
        raise LauncherError("ATHO_BUILD_JOBS/CARGO_BUILD_JOBS must be at least 1")
    return jobs


def _low_memory_override(environment: dict[str, str]) -> bool | None:
    raw = environment.get("ATHO_LOW_MEMORY_BUILD")
    if raw is None:
        return None
    normalized = raw.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise LauncherError(
        "ATHO_LOW_MEMORY_BUILD must be 1/0, true/false, yes/no, or on/off"
    )


def recommend_build_resource_policy(
    *,
    cpu_count: int,
    total_memory_bytes: int | None,
    available_memory_bytes: int | None,
    environment: dict[str, str] | None = None,
) -> BuildResourcePolicy:
    environment = os.environ if environment is None else environment
    cpu_count = max(1, cpu_count)
    requested_jobs = _positive_job_override(environment)

    if requested_jobs is not None:
        jobs = requested_jobs
    elif total_memory_bytes is not None and total_memory_bytes <= LOW_MEMORY_TOTAL_LIMIT:
        jobs = 1
    elif available_memory_bytes is not None and available_memory_bytes <= 3 * GIB:
        jobs = 1
    elif total_memory_bytes is not None and total_memory_bytes <= 16 * GIB:
        jobs = min(cpu_count, 2)
    elif available_memory_bytes is not None and available_memory_bytes <= 6 * GIB:
        jobs = min(cpu_count, 2)
    else:
        # Large workspaces can spawn memory-heavy rustc/linker processes. Four
        # parallel jobs retains good throughput without blindly consuming every
        # logical CPU on desktop machines.
        jobs = min(cpu_count, 4)

    low_memory = _low_memory_override(environment)
    if low_memory is None:
        low_memory = (
            total_memory_bytes is not None
            and total_memory_bytes <= LOW_MEMORY_TOTAL_LIMIT
        ) or (
            available_memory_bytes is not None
            and available_memory_bytes <= LOW_MEMORY_AVAILABLE_LIMIT
        )

    return BuildResourcePolicy(
        jobs=max(1, jobs),
        low_memory=low_memory,
        total_memory_bytes=total_memory_bytes,
        available_memory_bytes=available_memory_bytes,
    )


def build_resource_policy() -> BuildResourcePolicy:
    total, available = detected_memory_bytes()
    return recommend_build_resource_policy(
        cpu_count=os.cpu_count() or 1,
        total_memory_bytes=total,
        available_memory_bytes=available,
    )


def cargo_build_environment(policy: BuildResourcePolicy) -> dict[str, str]:
    environment = os.environ.copy()
    environment["CARGO_BUILD_JOBS"] = str(policy.jobs)
    sdk = environment.get("ATHO_OPENCL_SDK")
    if sdk:
        # Explicit, operator-installed SDK only; never download native code.
        environment.setdefault("OPENCL_INCLUDE_DIR", str(Path(sdk) / "include"))
        environment.setdefault("OPENCL_LIB_DIR", str(Path(sdk) / "lib"))
    if policy.low_memory:
        # Keep the normal optimized release profile and all production safety
        # behavior, but remove the memory-heavy whole-program Thin-LTO phase.
        # A single codegen unit also prevents rustc from creating a second layer
        # of parallel LLVM work inside the one Cargo job.
        environment.setdefault("CARGO_PROFILE_RELEASE_LTO", "false")
        environment.setdefault("CARGO_PROFILE_RELEASE_CODEGEN_UNITS", "1")
    return environment


def default_runtime_root() -> Path:
    override = os.environ.get("ATHO_DATA_DIR")
    if override:
        return Path(override).expanduser()
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "Atho"
    if os.name == "nt":
        appdata = os.environ.get("APPDATA")
        if appdata:
            return Path(appdata) / "Atho"
        return Path.home() / "AppData" / "Roaming" / "Atho"
    xdg_data_home = os.environ.get("XDG_DATA_HOME")
    if xdg_data_home:
        return Path(xdg_data_home) / "Atho"
    return Path.home() / ".local" / "share" / "Atho"


def binary_dir_is_usable(path: Path) -> bool:
    return all(
        binary_is_usable(path / binary_name(name))
        for name in ("atho-qt", "athod", "atho-mine")
    )


def default_binary_dir(repo_root: Path) -> Path:
    # The public launchers are an operator path, so their implicit default must
    # never fall back to unoptimized developer binaries.  Returning a stale or
    # incomplete release directory is intentional: ``build_reason`` will then
    # rebuild it before launch.  Developers can still opt into debug binaries
    # explicitly with ``--release-dir target/debug``.
    if os.environ.get("CARGO_TARGET_DIR"):
        target = Path(os.environ["CARGO_TARGET_DIR"]).expanduser()
        return (target if target.is_absolute() else repo_root / target) / "release"
    if sys.platform == "win32":
        # Avoid sync-agent locks in OneDrive checkouts, without sharing stale
        # binaries between repositories or changing the wallet/data location.
        local = os.environ.get("LOCALAPPDATA")
        if local:
            identity = hashlib.sha256(str(repo_root.resolve()).encode()).hexdigest()[:16]
            return Path(local) / "Atho" / "build" / identity / "release"
    return repo_root / "target" / "release"


def normalize_entry_network(network: str) -> str:
    network = network.strip().lower()
    if network not in SUPPORTED_ENTRY_NETWORKS:
        raise LauncherError(
            f"unsupported launcher network {network!r}; supported launchers are "
            + ", ".join(sorted(SUPPORTED_ENTRY_NETWORKS))
        )
    return network


def parse_launcher_args(
    network: str,
    argv: Sequence[str] | None = None,
    *,
    prog: str | None = None,
) -> LauncherConfig:
    network = normalize_entry_network(network)
    repo_root = Path(__file__).resolve().parents[1]
    wrapper_name = prog or ENTRY_SCRIPT_NAMES[network]
    parser = argparse.ArgumentParser(
        prog=wrapper_name,
        allow_abbrev=False,
        description=(
            f"Build if needed and launch Atho {network} with the desktop client "
            "and managed local node."
        ),
    )
    parser.add_argument(
        "--data-dir",
        help="Override ATHO_DATA_DIR for the launched client and managed node.",
    )
    parser.add_argument(
        "--release-dir",
        help="Directory containing atho-qt and athod release binaries.",
    )
    parser.add_argument(
        "--cargo",
        default=shutil.which("cargo") or "cargo",
        help="Cargo executable to use when a rebuild is required.",
    )
    parser.add_argument(
        "--rebuild",
        action="store_true",
        help="Force a release rebuild before launch.",
    )
    parser.add_argument(
        "--no-build",
        action="store_true",
        help="Refuse to build missing or stale binaries.",
    )
    parser.add_argument(
        "--network-overrides-local",
        action="store_true",
        help=(
            "Force the next launch to discard local chain databases before syncing, "
            "so network state wins over local state. Wallet files are preserved."
        ),
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the resolved build and launch commands without executing them.",
    )
    args, forwarded = parser.parse_known_args(argv)
    validate_forwarded_args(network, wrapper_name, forwarded)
    runtime_root = Path(args.data_dir).expanduser() if args.data_dir else default_runtime_root()
    binary_dir = (
        Path(args.release_dir).expanduser()
        if args.release_dir
        else default_binary_dir(repo_root)
    )
    return LauncherConfig(
        network=network,
        repo_root=repo_root,
        release_dir=binary_dir,
        runtime_root=runtime_root,
        cargo_bin=args.cargo,
        rebuild=args.rebuild,
        no_build=args.no_build,
        network_overrides_local=args.network_overrides_local,
        dry_run=args.dry_run,
        forwarded_args=tuple(forwarded),
    )


def validate_forwarded_args(network: str, prog: str, forwarded: Sequence[str]) -> None:
    for value in forwarded:
        flag = value.split("=", 1)[0]
        if flag in RESERVED_FORWARDED_FLAGS:
            raise LauncherError(
                f"{prog} owns the {network} network, data directory, and managed local-node "
                f"mode; remove forwarded argument {value!r} or use the launcher's --data-dir option."
            )
        if value.lower() in NETWORK_TOKENS:
            raise LauncherError(
                f"{prog} always launches {network}; remove forwarded network argument {value!r}."
            )


def iter_source_files(repo_root: Path) -> Iterable[Path]:
    for relative in SOURCE_PATHS:
        path = repo_root / relative
        if not path.exists():
            continue
        if path.is_file():
            yield path
            continue
        for child in path.rglob("*"):
            if child.is_file():
                yield child


def latest_source_mtime(repo_root: Path) -> float:
    latest = 0.0
    for path in iter_source_files(repo_root):
        latest = max(latest, path.stat().st_mtime)
    return latest


def binary_is_usable(path: Path) -> bool:
    if not path.is_file():
        return False
    if os.name == "nt":
        return True
    return os.access(path, os.X_OK)


def build_reason(config: LauncherConfig) -> str | None:
    if config.rebuild:
        return "forced rebuild requested"
    if not binary_is_usable(config.qt_binary):
        return f"missing {config.qt_binary.name}"
    if not binary_is_usable(config.node_binary):
        return f"missing {config.node_binary.name}"
    if not binary_is_usable(config.miner_binary):
        return f"missing {config.miner_binary.name}"
    if config.release_dir.name == "debug":
        return None
    if not config.gpu_build_stamp.is_file():
        return "missing launcher build stamp"
    newest_source = latest_source_mtime(config.repo_root)
    oldest_binary = min(
        config.qt_binary.stat().st_mtime,
        config.node_binary.stat().st_mtime,
        config.miner_binary.stat().st_mtime,
        config.gpu_build_stamp.stat().st_mtime,
    )
    if newest_source > oldest_binary:
        return "source tree is newer than release binaries"
    return None


def verify_cargo_available(cargo_bin: str) -> None:
    if shutil.which(cargo_bin) is None:
        raise LauncherError(
            f"cargo executable not found: {cargo_bin}. Install Rust with rustup or pass --cargo /path/to/cargo."
        )


def gpu_build_help() -> str:
    if sys.platform == "darwin":
        return (
            "GPU-enabled Atho builds on macOS require Xcode Command Line Tools and the system "
            "OpenCL framework. Run `xcode-select --install`, reopen the terminal, and rebuild."
        )
    if os.name == "nt":
        return (
            "GPU-enabled Atho builds on Windows require Visual Studio Build Tools with C++ "
            "support and a working vendor OpenCL SDK/runtime. Install the MSVC C++ build "
            "tools, reopen an x64 developer shell or terminal, and rebuild."
        )
    return (
        "GPU-enabled Atho builds on Linux require a C/C++ toolchain plus OpenCL headers and "
        "runtime libraries. Install a compiler such as `g++` or `clang++`, install "
        "`opencl-headers` and `ocl-icd-opencl-dev` (package names vary by distro), install "
        "your vendor OpenCL ICD/runtime, then rebuild."
    )


def gpu_build_preflight_reason() -> str | None:
    if sys.platform == "darwin" or os.name == "nt":
        return None

    compiler = os.environ.get("CXX")
    if compiler:
        compiler_available = shutil.which(compiler) is not None
        compiler_label = compiler
    else:
        compiler_label = next(
            (candidate for candidate in ("c++", "g++", "clang++") if shutil.which(candidate)),
            "",
        )
        compiler_available = bool(compiler_label)
    if not compiler_available:
        return "no C++ compiler found for gpu-native build"

    include_candidates = [
        Path("/usr/include/CL/cl.h"),
        Path("/usr/local/include/CL/cl.h"),
        Path("/opt/include/CL/cl.h"),
    ]
    if os.environ.get("OPENCL_INCLUDE_DIR"):
        include_candidates.append(Path(os.environ["OPENCL_INCLUDE_DIR"]) / "CL" / "cl.h")
    if os.environ.get("ATHO_OPENCL_SDK"):
        include_candidates.append(Path(os.environ["ATHO_OPENCL_SDK"]) / "include" / "CL" / "cl.h")
    if not any(path.is_file() for path in include_candidates):
        return "OpenCL headers not found (missing CL/cl.h)"

    return None


def run_build_command(
    config: LauncherConfig,
    command: list[str],
    description: str,
    policy: BuildResourcePolicy,
) -> subprocess.CompletedProcess[str] | None:
    # Build exactly where this launcher will look, including the Windows
    # local target and explicit CARGO_TARGET_DIR. No stale-binary mirroring.
    if config.release_dir.name in ("release", "debug"):
        command = [*command, "--target-dir", str(config.release_dir.parent)]
    print(f"[atho-launch] {description}: {' '.join(command)}")
    if config.dry_run:
        return None
    return subprocess.run(
        command,
        cwd=config.repo_root,
        text=True,
        env=cargo_build_environment(policy),
    )


def write_build_stamp(config: LauncherConfig, mode: str) -> None:
    config.gpu_build_stamp.parent.mkdir(parents=True, exist_ok=True)
    config.gpu_build_stamp.write_text(f"{mode}\n", encoding="utf-8")


def build_release_binaries(config: LauncherConfig) -> None:
    verify_cargo_available(config.cargo_bin)
    policy = build_resource_policy()
    print(f"[atho-launch] build resources: {policy.summary()}")
    if config.release_dir.name == "debug":
        command = [
            config.cargo_bin,
            "build",
            "-p",
            "atho-node",
            "-p",
            "atho-qt",
        ]
        result = run_build_command(
            config,
            command,
            f"building debug binaries for {config.network}",
            policy,
        )
        if config.dry_run:
            return
        assert result is not None
        if result.returncode != 0:
            raise LauncherError(
                "Atho debug build failed. Fix the Rust/toolchain errors above and rerun the launcher."
            )
        return

    gpu_skip_reason = gpu_build_preflight_reason()
    if gpu_skip_reason is not None:
        print(
            "[atho-launch] GPU-native build skipped. "
            f"{gpu_skip_reason}. Building CPU-only release binaries instead."
        )
        cpu_command = [
            config.cargo_bin,
            "build",
            "--release",
            "-p",
            "atho-node",
            "-p",
            "atho-qt",
        ]
        fallback = run_build_command(
            config,
            cpu_command,
            f"building CPU-only release binaries for {config.network}",
            policy,
        )
        if config.dry_run:
            return
        assert fallback is not None
        if fallback.returncode != 0:
            raise LauncherError(
                "Atho build failed.\n"
                "The launcher skipped the GPU-native build because the required native "
                "prerequisites were not found, and the CPU-only build also failed. "
                "Fix the Rust/toolchain errors above and rerun the launcher."
            )
        write_build_stamp(config, "cpu-only")
        return

    gpu_command = [
        config.cargo_bin,
        "build",
        "--release",
        "-p",
        "atho-node",
        "-p",
        "atho-qt",
        "--features",
        "gpu-native",
    ]
    result = run_build_command(
        config,
        gpu_command,
        f"building GPU-enabled release binaries for {config.network}",
        policy,
    )
    if config.dry_run:
        print(
            "[atho-launch] note: if the GPU-native build fails, the launcher will warn and fall back to a CPU-only release build."
        )
        return
    assert result is not None
    if result.returncode == 0:
        write_build_stamp(config, "gpu-native")
        return

    print(
        "[atho-launch] warning: GPU-enabled build failed. "
        f"{gpu_build_help()} Falling back to a CPU-only release build.",
        file=sys.stderr,
    )
    cpu_command = [
        config.cargo_bin,
        "build",
        "--release",
        "-p",
        "atho-node",
        "-p",
        "atho-qt",
    ]
    fallback = run_build_command(
        config,
        cpu_command,
        f"building CPU-only fallback release binaries for {config.network}",
        policy,
    )
    assert fallback is not None
    if fallback.returncode != 0:
        raise LauncherError(
            "Atho build failed.\n"
            "The GPU-enabled build failed, and the CPU-only fallback build also failed. "
            "Fix the Rust/native toolchain errors above and rerun the launcher."
        )
    write_build_stamp(config, "cpu-only")


def prepare_runtime_root(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    for directory in RUNTIME_DIRS:
        (path / directory).mkdir(exist_ok=True)


def build_client_command(config: LauncherConfig) -> list[str]:
    command = [
        str(config.qt_binary),
        "--network",
        config.network,
        "--local-node",
    ]
    command.extend(config.forwarded_args)
    return command


def build_launch_env(config: LauncherConfig) -> dict[str, str]:
    env = os.environ.copy()
    env["ATHO_DATA_DIR"] = str(config.runtime_root)
    env["ATHO_NETWORK"] = config.network
    if config.network_overrides_local:
        env["ATHO_NETWORK_OVERRIDES_LOCAL"] = "1"
    return env


def ensure_binaries(config: LauncherConfig) -> None:
    reason = build_reason(config)
    if reason is None:
        return
    if config.no_build:
        raise LauncherError(
            "binaries are not ready: "
            f"{reason}. Re-run without --no-build or build with "
            "`cargo build --release -p atho-node -p atho-qt --features gpu-native` "
            "or let the launcher rebuild automatically."
        )
    build_release_binaries(config)
    if config.dry_run:
        return
    if (
        not binary_is_usable(config.qt_binary)
        or not binary_is_usable(config.node_binary)
        or not binary_is_usable(config.miner_binary)
        or (config.release_dir.name != "debug" and not config.gpu_build_stamp.is_file())
    ):
        raise LauncherError(
            "release build finished but required binaries are still missing: "
            f"{config.qt_binary} {config.node_binary} {config.miner_binary}"
        )


def run_launcher(
    network: str,
    argv: Sequence[str] | None = None,
    *,
    prog: str | None = None,
    compatibility_note: str | None = None,
) -> int:
    config = parse_launcher_args(network, argv, prog=prog)
    prepare_runtime_root(config.runtime_root)
    ensure_binaries(config)
    command = build_client_command(config)
    env = build_launch_env(config)
    if compatibility_note:
        print(f"[atho-launch] {compatibility_note}")
    print(f"[atho-launch] network={config.network}")
    print(f"[atho-launch] runtime_root={config.runtime_root}")
    print(f"[atho-launch] qt_binary={config.qt_binary}")
    print(f"[atho-launch] node_binary={config.node_binary}")
    print(f"[atho-launch] env ATHO_NETWORK={env['ATHO_NETWORK']}")
    if config.network_overrides_local:
        print("[atho-launch] network_overrides_local=true")
    print(f"[atho-launch] launching: {' '.join(command)}")
    if config.dry_run:
        return 0
    # Replace the Python wrapper with the Rust desktop client so Python is not
    # in the steady-state runtime path.
    os.execvpe(command[0], command, env)
    return 0


def main(
    network: str,
    argv: Sequence[str] | None = None,
    *,
    prog: str | None = None,
    compatibility_note: str | None = None,
) -> int:
    try:
        return run_launcher(
            network,
            argv,
            prog=prog,
            compatibility_note=compatibility_note,
        )
    except subprocess.CalledProcessError as exc:
        print(
            f"[atho-launch] build failed with exit code {exc.returncode}. "
            "Fix the Rust build errors above, then re-run the launcher.",
            file=sys.stderr,
        )
        return exc.returncode
    except LauncherError as exc:
        print(f"[atho-launch] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main("testnet", sys.argv[1:], prog="runtime_launcher.py"))
