#!/usr/bin/env python3
"""Cross-compile the Go IPGuard Sidecar (`ipguard-engine`) for Moltskin release targets."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
IPGUARD_DIR = ROOT / "ipguard"
MAIN_PKG = "./cmd/ipguard-engine"

SUPPORTED_TARGETS: tuple[str, ...] = (
    "darwin/arm64",
    "darwin/amd64",
    "linux/amd64",
    "windows/amd64",
)


def _read_app_version() -> str:
    init_py = ROOT / "moltskin" / "__init__.py"
    try:
        text = init_py.read_text(encoding="utf-8")
    except OSError:
        return "source"
    match = re.search(r'^__version__\s*=\s*"([^"]+)"', text, re.MULTILINE)
    return match.group(1) if match else "source"


def _detect_host_target() -> str:
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        goos = "darwin"
    elif sys_name == "linux":
        goos = "linux"
    elif sys_name in ("windows", "win32"):
        goos = "windows"
    else:
        raise RuntimeError(f"Unsupported host OS for ipguard-engine: {platform.system()}")

    machine = platform.machine().lower()
    if machine in ("arm64", "aarch64"):
        goarch = "arm64"
    elif machine in ("x86_64", "amd64", "x64"):
        goarch = "amd64"
    else:
        raise RuntimeError(f"Unsupported host architecture for ipguard-engine: {platform.machine()}")

    target = f"{goos}/{goarch}"
    if target not in SUPPORTED_TARGETS:
        raise RuntimeError(f"Unsupported host target {target}; supported: {', '.join(SUPPORTED_TARGETS)}")
    return target


def _parse_target(raw: str) -> tuple[str, str]:
    target = raw.strip().lower()
    if target == "host":
        target = _detect_host_target()
    if target not in SUPPORTED_TARGETS:
        raise ValueError(f"Unsupported target {raw!r}; expected one of: {', '.join(SUPPORTED_TARGETS)}")
    goos, goarch = target.split("/", 1)
    return goos, goarch


def build_target(
    goos: str,
    goarch: str,
    out_path: Path,
    *,
    version: str,
    go_bin: str,
) -> Path:
    if not (IPGUARD_DIR / "go.mod").is_file():
        raise FileNotFoundError(f"Missing Go module at {IPGUARD_DIR / 'go.mod'}")

    out_path = out_path.resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env["CGO_ENABLED"] = "0"
    env["GOOS"] = goos
    env["GOARCH"] = goarch

    ldflags = f"-w -s -X main.Version={version}"
    cmd = [
        go_bin,
        "build",
        "-trimpath",
        f"-ldflags={ldflags}",
        "-o",
        str(out_path),
        MAIN_PKG,
    ]
    subprocess.run(cmd, cwd=str(IPGUARD_DIR), env=env, check=True)
    if goos != "windows":
        out_path.chmod(0o755)
    return out_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build or cross-compile ipguard-engine.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--target",
        default="host",
        help="Target <os/arch> (darwin/arm64, darwin/amd64, linux/amd64, windows/amd64, or 'host').",
    )
    group.add_argument(
        "--all",
        action="store_true",
        help="Build all 4 supported release targets.",
    )
    parser.add_argument(
        "--out-dir",
        default="",
        help="Output directory (defaults to ipguard/bin for single target, dist/ipguard-engine for --all).",
    )
    parser.add_argument(
        "--out-file",
        default="",
        help="Exact output file path (valid only for single-target builds).",
    )
    parser.add_argument(
        "--version",
        default="",
        help="Version string embedded into main.Version (defaults to moltskin/__init__.py version).",
    )
    args = parser.parse_args(argv)

    if args.all and args.out_file:
        parser.error("--out-file cannot be used with --all")

    go_bin = shutil.which("go")
    if not go_bin:
        print("ERROR: Go toolchain ('go') not found in PATH", file=sys.stderr)
        return 1

    version = args.version.strip() or _read_app_version()

    if args.all:
        out_dir = Path(args.out_dir) if args.out_dir else (ROOT / "dist" / "ipguard-engine")
        for target in SUPPORTED_TARGETS:
            goos, goarch = _parse_target(target)
            ext = ".exe" if goos == "windows" else ""
            out_path = out_dir / f"ipguard-engine-{goos}-{goarch}{ext}"
            built = build_target(goos, goarch, out_path, version=version, go_bin=go_bin)
            print(f"Built {target} -> {built}")
        return 0

    try:
        goos, goarch = _parse_target(args.target)
    except (ValueError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.out_file:
        out_path = Path(args.out_file)
    else:
        out_dir = Path(args.out_dir) if args.out_dir else (IPGUARD_DIR / "bin")
        ext = ".exe" if goos == "windows" else ""
        out_path = out_dir / f"ipguard-engine{ext}"

    built = build_target(goos, goarch, out_path, version=version, go_bin=go_bin)
    print(f"Built {goos}/{goarch} -> {built}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
