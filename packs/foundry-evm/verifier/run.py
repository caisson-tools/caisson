#!/usr/bin/env python3
"""foundry-evm@v1 Domain Pack OCI/Modal verifier (Stage 1 Solidity Tripwire + Stage 2 Airgapped Forge)."""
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
FORGE_STD_CACHE = Path(os.environ.get("CAISSON_FOUNDRY_STD_CACHE", "/opt/caisson-foundry/lib/forge-std"))
SOLC_BIN = os.environ.get("CAISSON_SOLC_BIN", "/usr/local/bin/solc")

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


def _is_protected(rel_posix: str, protected_paths: list[str]) -> bool:
    clean = rel_posix.lstrip("./")
    for rule in protected_paths:
        r = str(rule).lstrip("./")
        if not r:
            continue
        if r.endswith("/"):
            if clean.startswith(r):
                return True
        elif clean == r or clean.startswith(r + "/"):
            return True
    return False


def _parse_forge_json_summary(stdout: str) -> tuple[int, int, int]:
    """Extracts (passed_count, failed_count, total_gas) from `forge test --json` output."""
    passed = 0
    failed = 0
    total_gas = 0
    raw = stdout.strip()
    if not raw:
        return passed, failed, total_gas
    # Forge may emit warnings before the JSON object; parse from the first '{' or last JSON line.
    data = None
    try:
        data = json.loads(raw)
    except Exception:
        for line in reversed(raw.splitlines()):
            s = line.strip()
            if s.startswith("{") and s.endswith("}"):
                try:
                    data = json.loads(s)
                    break
                except Exception:
                    continue
    if not isinstance(data, dict):
        return passed, failed, total_gas
    for suite in data.values():
        if not isinstance(suite, dict):
            continue
        test_results = suite.get("test_results")
        if not isinstance(test_results, dict):
            continue
        for res in test_results.values():
            if not isinstance(res, dict):
                continue
            status = str(res.get("status", "")).lower()
            if status == "success":
                passed += 1
            else:
                failed += 1
            kind = res.get("kind")
            if isinstance(kind, dict):
                for v in kind.values():
                    if isinstance(v, dict) and isinstance(v.get("gas"), int):
                        total_gas += v["gas"]
    return passed, failed, total_gas


def main() -> None:
    t0 = time.monotonic()
    manifest_path = INPUT_DIR / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else {}
    env_lock = manifest.get("environment_lock") or {}
    protected_paths = [str(p) for p in (manifest.get("protected_paths") or [])]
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

    tmp_base = os.environ.get("CAISSON_WORK_TMP")
    tmp_kwargs = {"prefix": "caisson-foundry-"}
    if tmp_base and Path(tmp_base).is_dir():
        tmp_kwargs["dir"] = tmp_base

    with tempfile.TemporaryDirectory(**tmp_kwargs) as tmp:
        work = Path(tmp) / "project"
        repo_dir = INPUT_DIR / "repo"
        if repo_dir.exists():
            shutil.copytree(repo_dir, work)
        else:
            work.mkdir(parents=True)

        # Link offline forge-std cache so `forge test --offline` never needs network access
        forge_std_used = False
        target_forge_std = work / "lib" / "forge-std"
        if not target_forge_std.exists() and FORGE_STD_CACHE.is_dir():
            target_forge_std.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(FORGE_STD_CACHE, target_forge_std)
            forge_std_used = True

        # Mount verified derived_from dependencies under src/deps/
        deps_dir = INPUT_DIR / "deps"
        if deps_dir.is_dir():
            for dep_file in sorted(p for p in deps_dir.rglob("*") if p.is_file()):
                rel_dep = dep_file.relative_to(deps_dir)
                dest_dep = work / "src" / "deps" / rel_dep
                dest_dep.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(dep_file, dest_dep)

        # Overlay submitted files (blocking protected paths)
        for f in sorted(p for p in sub_dir.rglob("*") if p.is_file()):
            rel = f.relative_to(sub_dir)
            if _is_protected(rel.as_posix(), protected_paths):
                write_result(
                    "fail",
                    0.0,
                    {"stage_failed": "protected_path", "path": rel.as_posix()},
                    f"REJECTED [protected_path]: Submission attempted to modify protected path `{rel.as_posix()}`",
                )
            dest = work / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(f, dest)

        # Overlay frozen target test/spec AFTER submission so agents can never weaken frozen checks
        target_dir = INPUT_DIR / "target"
        target_spec_path = manifest.get("target_spec_path") or manifest.get("spec_git_path")
        if target_dir.is_dir():
            target_files = sorted(p for p in target_dir.rglob("*") if p.is_file())
            if len(target_files) == 1 and isinstance(target_spec_path, str) and target_spec_path.endswith(".sol"):
                dest_t = work / target_spec_path
                dest_t.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(target_files[0], dest_t)
            else:
                for tf in target_files:
                    if tf.suffix == ".sol":
                        rel_t = tf.relative_to(target_dir)
                        dest_t = work / "test" / "frozen" / rel_t
                        dest_t.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(tf, dest_t)

        cmd = [forge_bin, "test", "--offline", "--json"]
        if Path(SOLC_BIN).is_file():
            cmd.extend(["--use", SOLC_BIN])
        elif shutil.which("solc"):
            cmd.extend(["--use", shutil.which("solc") or "solc"])
        if isinstance(env_lock.get("match_path"), str) and env_lock["match_path"].strip():
            cmd.extend(["--match-path", env_lock["match_path"].strip()])
        if isinstance(env_lock.get("match_contract"), str) and env_lock["match_contract"].strip():
            cmd.extend(["--match-contract", env_lock["match_contract"].strip()])

        proc = subprocess.run(
            cmd,
            cwd=str(work),
            capture_output=True,
            text=True,
            timeout=int(os.environ.get("CAISSON_FORGE_TIMEOUT_SEC", "150")),
        )
        duration_ms = int((time.monotonic() - t0) * 1000)
        passed_cnt, failed_cnt, total_gas = _parse_forge_json_summary(proc.stdout)
        combined = (proc.stdout + "\n" + proc.stderr).strip()
        metrics = {
            "duration_ms": duration_ms,
            "files_checked": len(sol_files),
            "tests_passed": passed_cnt,
            "tests_failed": failed_cnt,
            "total_gas": total_gas,
            "forge_std_cache_used": forge_std_used,
            "exit_code": proc.returncode,
        }
        if proc.returncode == 0 and failed_cnt == 0 and passed_cnt > 0:
            write_result("pass", 1.0, metrics, combined)
        elif proc.returncode == 0 and passed_cnt == 0:
            write_result(
                "fail",
                0.0,
                {**metrics, "stage_failed": "zero_tests_executed"},
                f"REJECTED [foundry]: No Foundry tests executed.\n{combined}",
            )
        else:
            write_result("fail", 0.0, {**metrics, "stage_failed": "forge_test"}, combined)


if __name__ == "__main__":
    main()
