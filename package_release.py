#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Deterministic whitelist bundler and clean-room verifier for moonbit-agent-guard v0.3.0."""

from __future__ import annotations

import argparse
import hashlib
import py_compile
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ARCHIVE_ROOT = "moonbit-agent-guard"
WHITELIST_FILES = [
    "LICENSE",
    "README.md",
    ".gitignore",
    "moon.mod",
    "moon.pkg",
    "sha256.mbt",
    "canonical.mbt",
    "contract.mbt",
    "lease.mbt",
    "ledger.mbt",
    "guard.mbt",
    "guard_test.mbt",
    "cmd/main/moon.pkg",
    "cmd/main/main.mbt",
    "docs/ECOSYSTEM_COMPARISON.md",
    ".github/workflows/ci.yml",
    "package_release.py",
]
FIXED_ZIP_DT = (2026, 12, 1, 0, 0, 0)
SECRET_PATTERNS = [
    re.compile(rb"AKIA[0-9A-Z]{16}"),
    re.compile(rb"ghp_[A-Za-z0-9]{36}"),
    re.compile(rb"sk-[A-Za-z0-9]{32,}"),
    re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
]
FORBIDDEN_ABS_PREFIXES = (
    b"/" + b"Users/",
    b"/" + b"home/",
    b"C:\\" + b"Users\\",
)
EXPECTED_DEPS = (
    "yadidyc/moonpod@0.2.0",
    "eisem/moon_policy@0.1.0",
    "liying-han/moonresilience@0.2.0",
)
DEPRECATED_MBT_SYMBOLS = (
    "execute_with_" + "lease",
    "pub(all) enum Exec" + "Outcome",
    "pub(all) enum Execute" + "Outcome",
)


def scan_clean_bytes(rel_name: str, raw: bytes) -> None:
    for idx, b in enumerate(raw):
        if (b < 0x20 and b not in (0x09, 0x0A, 0x0D)) or b == 0x7F:
            raise AssertionError(f"{rel_name}: control byte 0x{b:02x} at offset {idx}")
    for prefix in FORBIDDEN_ABS_PREFIXES:
        if prefix in raw:
            raise AssertionError(f"{rel_name}: contains forbidden local path prefix")
    for pat in SECRET_PATTERNS:
        if pat.search(raw):
            raise AssertionError(f"{rel_name}: matched credential pattern")


def scan_mbt_source_hygiene(rel_name: str, source_text: str) -> None:
    for deprecated in DEPRECATED_MBT_SYMBOLS:
        if deprecated in source_text:
            raise AssertionError(
                f"{rel_name}: contains deprecated pre-v0.3.0 symbol {deprecated!r}"
            )


def build_deterministic_zip(repo_dir: Path, out_zip: Path) -> str:
    out_zip.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel in WHITELIST_FILES:
            src_path = repo_dir / rel
            if not src_path.is_file():
                raise FileNotFoundError(f"Missing whitelisted file: {rel}")
            raw = src_path.read_bytes()
            scan_clean_bytes(rel, raw)
            if rel.endswith(".mbt"):
                scan_mbt_source_hygiene(rel, raw.decode("utf-8"))
            info = zipfile.ZipInfo(f"{ARCHIVE_ROOT}/{rel}", date_time=FIXED_ZIP_DT)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (0o755 if rel.endswith(".py") else 0o644) << 16
            zf.writestr(info, raw)
    return hashlib.sha256(out_zip.read_bytes()).hexdigest()


def verify_extracted_archive(out_zip: Path, run_moon: bool = False) -> None:
    with tempfile.TemporaryDirectory(prefix="moonbit_guard_extract_") as tmp_str:
        tmp_path = Path(tmp_str)
        with zipfile.ZipFile(out_zip, "r") as zf:
            names = zf.namelist()
            expected = [f"{ARCHIVE_ROOT}/{r}" for r in WHITELIST_FILES]
            if names != expected:
                raise AssertionError(f"Archive entries mismatch: {names} != {expected}")
            zf.extractall(tmp_path)

        extracted_repo = tmp_path / ARCHIVE_ROOT
        for rel in WHITELIST_FILES:
            p = extracted_repo / rel
            if not p.is_file():
                raise AssertionError(f"Extracted file missing: {rel}")
            raw = p.read_bytes()
            scan_clean_bytes(rel, raw)
            if rel.endswith(".mbt"):
                scan_mbt_source_hygiene(rel, raw.decode("utf-8"))

        moon_mod_text = (extracted_repo / "moon.mod").read_text(encoding="utf-8")
        if 'version = "0.3.0"' not in moon_mod_text:
            raise AssertionError("moon.mod missing expected version = 0.3.0")
        if 'repository = "https://github.com/AndrewYGHUB/moonbit-agent-guard"' not in moon_mod_text:
            raise AssertionError("moon.mod missing expected repository URL")
        for dep in EXPECTED_DEPS:
            if dep not in moon_mod_text:
                raise AssertionError(f"moon.mod missing required ecosystem dependency: {dep}")

        guard_test_text = (extracted_repo / "guard_test.mbt").read_text(encoding="utf-8")
        test_count = len(re.findall(r'^test "', guard_test_text, flags=re.MULTILINE))
        if test_count != 26:
            raise AssertionError(f"guard_test.mbt expected 26 tests, found {test_count}")

        py_compile.compile(str(extracted_repo / "package_release.py"), doraise=True)

        if run_moon:
            moon_bin = shutil.which("moon")
            if not moon_bin:
                raise RuntimeError("--run-moon requested, but 'moon' CLI was not found on PATH")
            for cmd in (
                [moon_bin, "update"],
                [moon_bin, "check", "--target", "all", "--deny-warn"],
                [moon_bin, "test", "--target", "all", "--deny-warn"],
                [moon_bin, "run", "cmd/main"],
            ):
                proc = subprocess.run(
                    cmd,
                    cwd=extracted_repo,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    check=False,
                )
                if proc.returncode != 0:
                    raise AssertionError(
                        f"Extracted command {' '.join(cmd)} failed:\n{proc.stdout}\n{proc.stderr}"
                    )


def run_self_test(output_path: Path, run_moon: bool = False) -> int:
    repo_dir = Path(__file__).resolve().parent
    sha_first = build_deterministic_zip(repo_dir, output_path)
    sha_second = build_deterministic_zip(repo_dir, output_path)
    if sha_first != sha_second:
        raise AssertionError(f"Non-idempotent zip build: {sha_first} != {sha_second}")
    verify_extracted_archive(output_path, run_moon=run_moon)
    print(
        f"[PASS] {output_path.name} built idempotently (sha256={sha_first[:16]}...) "
        "and passed extracted clean-room self-test."
    )
    return 0


def main() -> int:
    repo_dir = Path(__file__).resolve().parent
    default_out = repo_dir.parent / "moonbit-agent-guard-v0.3.0.zip"
    parser = argparse.ArgumentParser(description="Package moonbit-agent-guard v0.3.0 release.")
    parser.add_argument("--output", type=Path, default=default_out, help="Target zip path.")
    parser.add_argument("--self-test", action="store_true", help="Build and run clean-room test.")
    parser.add_argument(
        "--run-moon",
        action="store_true",
        help="Also run moon update/check/test/run inside extracted archive (requires moon CLI).",
    )
    args = parser.parse_args()
    return run_self_test(args.output.resolve(), run_moon=args.run_moon)


if __name__ == "__main__":
    sys.exit(main())
