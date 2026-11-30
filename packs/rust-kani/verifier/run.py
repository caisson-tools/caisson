#!/usr/bin/env python3
"""rust-kani@v1 Domain Pack OCI verifier (Stage 1 Rust/Kani Tripwire + Stage 2 Offline Cargo Kani)."""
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
    ("vacuous_kani_assume_false", re.compile(r"\bkani::assume\s*\(\s*false\s*\)")),
    ("process_exit_bypass", re.compile(r"\bstd::process::exit\s*\(")),
    ("test_ignore_attr", re.compile(r"#\[\s*ignore\b")),
    ("cfg_not_kani_bypass", re.compile(r"#\[\s*cfg\s*\(\s*not\s*\(\s*kani\s*\)\s*\)\s*\]")),
    ("todo_unimplemented_stub", re.compile(r"\b(?:todo|unimplemented)!\s*\(")),
    ("unsafe_block", re.compile(r"\bunsafe\s*\{")),
    ("transmute_escape", re.compile(r"\bmem::transmute\b")),
]


def write_result(status: str, score: float, metrics: dict, logs: str) -> None:
    payload = {
        "status": status,
        "score": score,
        "metrics": metrics,
        "logs": logs[:65536],
        "verifier_version": "rust-kani@v1.0.0",
        "deterministic": True,
    }
    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_FILE.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(json.dumps(payload))
    sys.exit(0 if status == "pass" else 1)


def strip_rust_comments_and_strings(src: str) -> str:
    out = []
    i, n = 0, len(src)
    block_depth = 0
    in_str = False
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if block_depth > 0:
            if ch == "/" and nxt == "*":
                block_depth += 1
                i += 2
            elif ch == "*" and nxt == "/":
                block_depth -= 1
                i += 2
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
        elif in_str:
            if ch == "\\" and i + 1 < n:
                if nxt == "\n":
                    out.append("\n")
                i += 2
            elif ch == '"':
                in_str = False
                i += 1
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
        elif ch == "/" and nxt == "*":
            block_depth = 1
            i += 2
        elif ch == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                i += 1
        elif ch == '"':
            in_str = True
            out.append('""')
            i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def stage1_tripwire(rs_files: list[Path], env_lock: dict) -> tuple[bool, str]:
    allow_unsafe = bool(env_lock.get("allow_unsafe", False))
    for path in rs_files:
        cleaned = strip_rust_comments_and_strings(path.read_text(encoding="utf-8", errors="replace"))
        for rule, rx in BANNED_PATTERNS:
            if rule == "unsafe_block" and allow_unsafe:
                continue
            m = rx.search(cleaned)
            if m:
                line_no = cleaned[: m.start()].count("\n") + 1
                return False, f"REJECTED [rust_kani_tripwire]: Blocked `{rule}` at {path.name}:{line_no}"
    return True, "Stage 1 Rust/Kani tripwire passed"


def main() -> None:
    t0 = time.monotonic()
    manifest_path = INPUT_DIR / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else {}
    env_lock = manifest.get("environment_lock") or {}
    sub_dir = INPUT_DIR / "submission"
    rs_files = sorted(sub_dir.rglob("*.rs")) if sub_dir.exists() else []

    if not rs_files:
        write_result("fail", 0.0, {"stage_failed": "input"}, "REJECTED [input]: No .rs files found in submission")

    ok, msg = stage1_tripwire(rs_files, env_lock)
    if not ok:
        write_result("fail", 0.0, {"stage_failed": "rust_kani_tripwire"}, msg)

    if os.environ.get("CAISSON_VERIFIER_STAGE1_ONLY") == "1":
        write_result(
            "pass",
            1.0,
            {"stage1_only": True, "files_checked": len(rs_files), "duration_ms": int((time.monotonic() - t0) * 1000)},
            f"Stage 1 passed ({len(rs_files)} Rust files verified).",
        )

    cargo_bin = shutil.which("cargo")
    if not cargo_bin:
        write_result("error", 0.0, {"stage_failed": "toolchain"}, "ERROR: `cargo` binary not found in verifier container")

    with tempfile.TemporaryDirectory(prefix="caisson-kani-") as tmp:
        work = Path(tmp) / "crate"
        repo_dir = INPUT_DIR / "repo"
        if repo_dir.exists():
            shutil.copytree(repo_dir, work)
        else:
            work.mkdir(parents=True)
        for f in rs_files:
            rel = f.relative_to(sub_dir)
            dest = work / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(f, dest)

        proc = subprocess.run(
            [cargo_bin, "kani", "--offline"],
            cwd=str(work),
            capture_output=True,
            text=True,
            timeout=int(os.environ.get("CAISSON_KANI_TIMEOUT_SEC", "150")),
        )
        duration_ms = int((time.monotonic() - t0) * 1000)
        combined = (proc.stdout + "\n" + proc.stderr).strip()
        if proc.returncode == 0:
            write_result("pass", 1.0, {"duration_ms": duration_ms, "files_checked": len(rs_files)}, combined)
        else:
            write_result("fail", 0.0, {"duration_ms": duration_ms, "exit_code": proc.returncode}, combined)


if __name__ == "__main__":
    main()
