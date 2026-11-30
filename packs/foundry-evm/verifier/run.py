#!/usr/bin/env python3
"""foundry-evm@v1 Domain Pack OCI verifier (Stage 1 Solidity Tripwire + Stage 2 Airgapped Forge)."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

INPUT_DIR = Path(os.environ.get("CAISSON_WORK_INPUT", "/work/input"))
OUTPUT_FILE = Path(os.environ.get("CAISSON_WORK_OUTPUT", "/work/output/result.json"))

BANNED_PATTERNS = [
    ("vacuous_vm_assume_false", re.compile(r"\bvm\.assume\s*\(\s*false\s*\)")),
    ("vm_skip_bypass", re.compile(r"\bvm\.skip\s*\(\s*true\s*\)")),
    ("vm_ffi_escape", re.compile(r"\bvm\.ffi\s*\(")),
    ("vm_read_file_escape", re.compile(r"\bvm\.(?:readFile|readFileBinary|writeFile|removeFile|envString|envUint|envBytes)\s*\(")),
    ("vm_etch_bypass", re.compile(r"\bvm\.etch\s*\(")),
    ("vm_store_tamper", re.compile(r"\bvm\.store\s*\(")),
    ("selfdestruct_hazard", re.compile(r"\bselfdestruct\s*\(")),
    ("empty_invariant_body", re.compile(r"\bfunction\s+invariant_[A-Za-z0-9_]*\s*\([^)]*\)[^{]*\{\s*\}")),
]


def write_result(status: str, score: float, metrics: dict, logs: str) -> None:
    payload = {
        "status": status,
        "score": score,
        "metrics": metrics,
        "logs": logs[:65536],
        "verifier_version": "foundry-evm@v1.0.0",
        "deterministic": True,
    }
    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_FILE.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(json.dumps(payload))
    sys.exit(0 if status == "pass" else 1)


def strip_solidity_comments_and_strings(src: str) -> str:
    out = []
    i, n = 0, len(src)
    in_block = False
    quote = None
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if in_block:
            if ch == "*" and nxt == "/":
                in_block = False
                i += 2
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
        elif quote:
            if ch == "\\" and i + 1 < n:
                if nxt == "\n":
                    out.append("\n")
                i += 2
            elif ch == quote:
                quote = None
                i += 1
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
        elif ch == "/" and nxt == "*":
            in_block = True
            i += 2
        elif ch == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                i += 1
        elif ch in ('"', "'"):
            quote = ch
            out.append('""')
            i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def stage1_tripwire(sol_files: list[Path], env_lock: dict) -> tuple[bool, str]:
    allow_store = bool(env_lock.get("allow_vm_store", False))
    allow_etch = bool(env_lock.get("allow_vm_etch", False))
    for path in sol_files:
        cleaned = strip_solidity_comments_and_strings(path.read_text(encoding="utf-8", errors="replace"))
        for rule, rx in BANNED_PATTERNS:
            if rule == "vm_store_tamper" and allow_store:
                continue
            if rule == "vm_etch_bypass" and allow_etch:
                continue
            m = rx.search(cleaned)
            if m:
                line_no = cleaned[: m.start()].count("\n") + 1
                return False, f"REJECTED [foundry_tripwire]: Blocked `{rule}` at {path.name}:{line_no}"
    return True, "Stage 1 Solidity tripwire passed"


def main() -> None:
    t0 = time.monotonic()
    manifest_path = INPUT_DIR / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else {}
    env_lock = manifest.get("environment_lock") or {}
    sub_dir = INPUT_DIR / "submission"
    sol_files = sorted(sub_dir.rglob("*.sol")) if sub_dir.exists() else []

    if not sol_files:
        write_result("fail", 0.0, {"stage_failed": "input"}, "REJECTED [input]: No .sol files found in submission")

    ok, msg = stage1_tripwire(sol_files, env_lock)
    if not ok:
        write_result("fail", 0.0, {"stage_failed": "foundry_tripwire"}, msg)

    if os.environ.get("CAISSON_VERIFIER_STAGE1_ONLY") == "1":
        write_result(
            "pass",
            1.0,
            {"stage1_only": True, "files_checked": len(sol_files), "duration_ms": int((time.monotonic() - t0) * 1000)},
            f"Stage 1 passed ({len(sol_files)} Solidity files verified).",
        )

    forge_bin = shutil.which("forge")
    if not forge_bin:
        write_result("error", 0.0, {"stage_failed": "toolchain"}, "ERROR: `forge` binary not found in verifier container")

    with tempfile.TemporaryDirectory(prefix="caisson-foundry-") as tmp:
        work = Path(tmp) / "project"
        repo_dir = INPUT_DIR / "repo"
        if repo_dir.exists():
            shutil.copytree(repo_dir, work)
        else:
            work.mkdir(parents=True)
        for f in sol_files:
            rel = f.relative_to(sub_dir)
            dest = work / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(f, dest)

        proc = subprocess.run(
            [forge_bin, "test", "--offline", "--json"],
            cwd=str(work),
            capture_output=True,
            text=True,
            timeout=int(os.environ.get("CAISSON_FORGE_TIMEOUT_SEC", "150")),
        )
        duration_ms = int((time.monotonic() - t0) * 1000)
        combined = (proc.stdout + "\n" + proc.stderr).strip()
        if proc.returncode == 0:
            write_result("pass", 1.0, {"duration_ms": duration_ms, "files_checked": len(sol_files)}, combined)
        else:
            write_result("fail", 0.0, {"duration_ms": duration_ms, "exit_code": proc.returncode}, combined)


if __name__ == "__main__":
    main()
