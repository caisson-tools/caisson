#!/usr/bin/env python3
"""math-counterexample@v1 canonical BYOV oci_container verifier (E2-4).

Sandboxed Python / SAT / SMT counterexample verifier conforming to Doc 04 §3.2:
  - Read-only inputs:
      /work/input/manifest.json
      /work/input/target/       (frozen owner-authored checker.py and/or target.cnf / target.json)
      /work/input/submission/   (candidate witness.json OR counterexample.py script)
  - Writable scratch: /work/tmp/
  - Canonical output: /work/output/result.json
      {status, score, metrics, logs, verifier_version, deterministic}

Security properties:
  1. Stage 1 AST static tripwire blocks dangerous imports & builtins in submitted Python scripts
     (os, sys, subprocess, socket, urllib, http, ctypes, open, eval, exec, __import__, etc.).
  2. Candidate scripts execute in an isolated child process with restricted environment,
     temporary working directory, hard timeout, and POSIX resource limits (RLIMIT_AS / RLIMIT_CPU).
  3. Frozen target checker (`/work/input/target/checker.py` or DIMACS `.cnf`) always runs
     independently on the extracted JSON witness so a submission can never weaken the check.
"""
from __future__ import annotations

import ast
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

try:
    import resource
except ImportError:  # Windows host running local tests
    resource = None  # type: ignore[assignment]

VERIFIER_VERSION = "math-counterexample@v1.0.0"

INPUT_DIR = Path(os.environ.get("CAISSON_WORK_INPUT", "/work/input"))
TMP_DIR = Path(os.environ.get("CAISSON_WORK_TMP", "/work/tmp"))
OUTPUT_FILE = Path(os.environ.get("CAISSON_WORK_OUTPUT", "/work/output/result.json"))

BANNED_MODULES = {
    "os",
    "sys",
    "subprocess",
    "socket",
    "ssl",
    "urllib",
    "http",
    "ftplib",
    "smtplib",
    "poplib",
    "imaplib",
    "telnetlib",
    "xmlrpc",
    "requests",
    "httpx",
    "aiohttp",
    "shutil",
    "pathlib",
    "glob",
    "tempfile",
    "ctypes",
    "cffi",
    "multiprocessing",
    "concurrent",
    "threading",
    "signal",
    "pty",
    "fcntl",
    "termios",
    "resource",
    "importlib",
    "builtins",
    "inspect",
    "gc",
    "pickle",
    "marshal",
    "shelve",
    "webbrowser",
    "asyncio",
    "selectors",
    "posix",
    "nt",
    "winreg",
}

BANNED_BUILTINS = {
    "__import__",
    "eval",
    "exec",
    "compile",
    "open",
    "input",
    "breakpoint",
    "globals",
    "locals",
    "vars",
    "getattr",
    "setattr",
    "delattr",
}

BANNED_DUNDER_ATTRS = {
    "__subclasses__",
    "__bases__",
    "__mro__",
    "__globals__",
    "__builtins__",
    "__code__",
    "__closure__",
    "__loader__",
    "__spec__",
    "__import__",
}


def write_result(status: str, score: float, metrics: dict[str, Any], logs: str) -> None:
    payload = {
        "status": status,
        "score": score,
        "metrics": metrics,
        "logs": str(logs)[:65536],
        "verifier_version": VERIFIER_VERSION,
        "deterministic": True,
    }
    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_FILE.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(payload))
    sys.exit(0 if status == "pass" else 1)


def stage1_python_ast_tripwire(py_path: Path) -> tuple[bool, str]:
    """AST-level static tripwire blocking I/O, network, exec, and sandbox escape primitives."""
    try:
        source = py_path.read_text(encoding="utf-8")
    except Exception as exc:
        return False, f"REJECTED [stage_1_ast]: Cannot read {py_path.name}: {exc}"

    try:
        tree = ast.parse(source, filename=py_path.name)
    except SyntaxError as exc:
        return False, f"REJECTED [stage_1_ast]: SyntaxError in {py_path.name}:{exc.lineno}: {exc.msg}"

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root in BANNED_MODULES:
                    return (
                        False,
                        f"REJECTED [stage_1_ast]: Blocked import `{alias.name}` at {py_path.name}:{node.lineno}",
                    )
        elif isinstance(node, ast.ImportFrom):
            mod = (node.module or "").split(".")[0]
            if mod in BANNED_MODULES:
                return (
                    False,
                    f"REJECTED [stage_1_ast]: Blocked from-import `{node.module}` at {py_path.name}:{node.lineno}",
                )
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in BANNED_BUILTINS:
                return (
                    False,
                    f"REJECTED [stage_1_ast]: Blocked builtin call `{node.func.id}` at {py_path.name}:{node.lineno}",
                )
        elif isinstance(node, ast.Attribute):
            if node.attr in BANNED_DUNDER_ATTRS:
                return (
                    False,
                    f"REJECTED [stage_1_ast]: Blocked attribute `{node.attr}` at {py_path.name}:{node.lineno}",
                )

    return True, ""


def verify_dimacs_cnf_witness(cnf_path: Path, witness: dict[str, Any]) -> tuple[bool, str, dict[str, Any]]:
    """Deterministic pure-Python DIMACS CNF SAT assignment verifier."""
    num_vars = 0
    clauses: list[list[int]] = []
    for raw_line in cnf_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("c") or line.startswith("%") or line == "0":
            continue
        if line.startswith("p "):
            parts = line.split()
            if len(parts) >= 4 and parts[1] == "cnf":
                num_vars = int(parts[2])
            continue
        lits = [int(tok) for tok in line.split() if tok != "0"]
        if lits:
            clauses.append(lits)

    assignment = witness.get("assignment")
    if not isinstance(assignment, (dict, list)):
        return False, "DIMACS witness must contain 'assignment' (dict[str, bool] or list[int]).", {}

    truth: dict[int, bool] = {}
    if isinstance(assignment, list):
        for lit in assignment:
            if not isinstance(lit, int) or lit == 0:
                return False, f"Invalid literal {lit!r} in list assignment.", {}
            var = abs(lit)
            val = lit > 0
            if var in truth and truth[var] != val:
                return False, f"Conflicting assignment for variable {var}.", {}
            truth[var] = val
    else:
        for k, v in assignment.items():
            var = int(k)
            if var <= 0 or not isinstance(v, bool):
                return False, f"Invalid assignment entry {k!r}: {v!r}.", {}
            truth[var] = v

    unsat_indices: list[int] = []
    for idx, clause in enumerate(clauses, start=1):
        sat = False
        for lit in clause:
            var = abs(lit)
            if var in truth and ((lit > 0 and truth[var]) or (lit < 0 and not truth[var])):
                sat = True
                break
        if not sat:
            unsat_indices.append(idx)

    metrics = {
        "mode": "dimacs_cnf",
        "num_vars": num_vars,
        "num_clauses": len(clauses),
        "unsatisfied_clauses": len(unsat_indices),
    }
    if unsat_indices:
        return False, f"Assignment leaves {len(unsat_indices)} clause(s) unsatisfied (first: #{unsat_indices[0]}).", metrics
    return True, f"Verified SAT witness satisfying all {len(clauses)} DIMACS CNF clauses.", metrics


def run_candidate_script(script_path: Path, timeout_sec: int, max_mem_mb: int) -> tuple[bool, Any, str, int]:
    """Executes a Stage-1-cleared candidate script in a clean subprocess to produce a JSON witness."""
    TMP_DIR.mkdir(parents=True, exist_ok=True)
    run_dir = Path(tempfile.mkdtemp(prefix="cex-run-", dir=str(TMP_DIR)))
    t0 = time.monotonic()

    def _preexec() -> None:
        if resource is not None:
            try:
                mem_bytes = max_mem_mb * 1024 * 1024
                resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))
            except Exception:
                pass
            try:
                resource.setrlimit(resource.RLIMIT_CPU, (timeout_sec, timeout_sec + 2))
            except Exception:
                pass

    env = {
        "PATH": os.environ.get("PATH", ""),
        "PYTHONNOUSERSITE": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "HOME": str(run_dir),
    }

    try:
        proc = subprocess.run(
            [sys.executable, "-I", str(script_path)],
            cwd=str(run_dir),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            preexec_fn=_preexec if resource is not None else None,
        )
    except subprocess.TimeoutExpired:
        elapsed = int((time.monotonic() - t0) * 1000)
        return False, None, f"Candidate script timed out after {timeout_sec}s.", elapsed

    elapsed = int((time.monotonic() - t0) * 1000)
    if proc.returncode != 0:
        return (
            False,
            None,
            f"Candidate script exited with code {proc.returncode}:\n{proc.stdout}\n{proc.stderr}",
            elapsed,
        )

    raw_out = proc.stdout.strip()
    if not raw_out:
        return False, None, "Candidate script produced empty stdout (expected JSON witness object).", elapsed

    # Accept either the full stdout as JSON or the final non-empty JSON line
    witness = None
    try:
        witness = json.loads(raw_out)
    except json.JSONDecodeError:
        for line in reversed(raw_out.splitlines()):
            line = line.strip()
            if not line:
                continue
            try:
                witness = json.loads(line)
                break
            except json.JSONDecodeError:
                continue

    if not isinstance(witness, dict):
        return False, None, f"Candidate script output must parse to a JSON object; got: {raw_out[:400]}", elapsed

    return True, witness, proc.stderr.strip(), elapsed


def load_target_checker(checker_path: Path):
    spec = importlib.util.spec_from_file_location("caisson_frozen_target_checker", str(checker_path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load frozen target checker from {checker_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    fn = getattr(mod, "check_counterexample", None) or getattr(mod, "verify_witness", None)
    if not callable(fn):
        raise RuntimeError("Frozen target checker.py must export `check_counterexample(witness)` or `verify_witness(witness)`")
    return fn


def main() -> None:
    t0 = time.monotonic()

    manifest_path = INPUT_DIR / "manifest.json"
    manifest: dict[str, Any] = {}
    if manifest_path.exists():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception as exc:
            write_result("error", 0.0, {"stage_failed": "manifest_parse"}, f"Invalid manifest.json: {exc}")

    target_dir = INPUT_DIR / "target"
    sub_dir = INPUT_DIR / "submission"

    if not sub_dir.exists():
        write_result("fail", 0.0, {"stage_failed": "missing_submission"}, "Missing /work/input/submission directory.")

    sub_files = sorted([p for p in sub_dir.rglob("*") if p.is_file()])
    if not sub_files:
        write_result("fail", 0.0, {"stage_failed": "empty_submission"}, "Submission contains zero files.")

    # Stage 1: Run AST static tripwire on every submitted .py file
    py_files = [p for p in sub_files if p.suffix == ".py"]
    for pyf in py_files:
        ok, msg = stage1_python_ast_tripwire(pyf)
        if not ok:
            write_result(
                "fail",
                0.0,
                {"stage_failed": "stage_1_ast", "file": pyf.name, "duration_ms": int((time.monotonic() - t0) * 1000)},
                msg,
            )

    # Extract witness (either direct witness.json OR executing entrypoint .py script)
    timeout_sec = int(manifest.get("timeout_seconds", 30))
    max_mem_mb = int(manifest.get("max_memory_mb", 1024))
    script_ms = 0
    witness: dict[str, Any] | None = None

    json_files = [p for p in sub_files if p.suffix == ".json"]
    if py_files:
        entry_rel = manifest.get("entrypoint")
        entry = (sub_dir / entry_rel) if entry_rel and (sub_dir / entry_rel).exists() else py_files[0]
        ok, w, err_logs, script_ms = run_candidate_script(entry, timeout_sec, max_mem_mb)
        if not ok:
            write_result(
                "fail",
                0.0,
                {"stage_failed": "candidate_execution", "script_ms": script_ms, "duration_ms": int((time.monotonic() - t0) * 1000)},
                err_logs,
            )
        witness = w
    elif json_files:
        try:
            parsed = json.loads(json_files[0].read_text(encoding="utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("Witness JSON root must be an object.")
            witness = parsed
        except Exception as exc:
            write_result("fail", 0.0, {"stage_failed": "witness_json_parse"}, f"Invalid witness JSON: {exc}")
    else:
        write_result(
            "fail",
            0.0,
            {"stage_failed": "unsupported_submission"},
            "Submission must include a Python script (.py) or JSON witness (.json).",
        )

    # Stage 2: Independent verification against frozen target specification
    if not target_dir.exists():
        write_result("error", 0.0, {"stage_failed": "missing_target"}, "Missing /work/input/target directory.")

    target_files = sorted([p for p in target_dir.rglob("*") if p.is_file()])
    checker_candidates = [p for p in target_files if p.suffix == ".py"]
    cnf_candidates = [p for p in target_files if p.suffix == ".cnf"]

    check_t0 = time.monotonic()
    reported_score: float | None = None
    if checker_candidates:
        try:
            checker_fn = load_target_checker(checker_candidates[0])
            res = checker_fn(witness)
        except Exception as exc:
            write_result(
                "error",
                0.0,
                {"stage_failed": "target_checker_error", "duration_ms": int((time.monotonic() - t0) * 1000)},
                f"Frozen target checker raised an error: {exc}",
            )

        if isinstance(res, tuple):
            passed = bool(res[0])
            msg = str(res[1]) if len(res) > 1 else ("Counterexample verified." if passed else "Witness rejected.")
            extra_metrics = res[2] if len(res) > 2 and isinstance(res[2], dict) else {}
            if len(res) > 3 and isinstance(res[3], (int, float)) and not isinstance(res[3], bool):
                reported_score = float(res[3])
        elif isinstance(res, dict):
            passed = bool(res.get("ok") or res.get("valid") or res.get("passed"))
            msg = str(res.get("message") or res.get("logs") or "")
            extra_metrics = res.get("metrics") if isinstance(res.get("metrics"), dict) else {}
            if isinstance(res.get("score"), (int, float)) and not isinstance(res.get("score"), bool):
                reported_score = float(res["score"])
        else:
            passed = bool(res)
            msg = "Counterexample verified." if passed else "Witness failed frozen predicate."
            extra_metrics = {}
    elif cnf_candidates:
        passed, msg, extra_metrics = verify_dimacs_cnf_witness(cnf_candidates[0], witness)
    else:
        write_result(
            "error",
            0.0,
            {"stage_failed": "missing_target_checker"},
            "Target directory must contain a frozen checker (.py) or DIMACS CNF (.cnf) file.",
        )

    check_ms = int((time.monotonic() - check_t0) * 1000)
    total_ms = int((time.monotonic() - t0) * 1000)

    metrics = {
        "script_ms": script_ms,
        "check_ms": check_ms,
        "duration_ms": total_ms,
        "witness_keys": sorted(list(witness.keys())),
        **extra_metrics,
    }

    if reported_score is None and isinstance(extra_metrics.get("score"), (int, float)) and not isinstance(extra_metrics.get("score"), bool):
        reported_score = float(extra_metrics["score"])

    if passed:
        final_score = reported_score if (reported_score is not None and reported_score == reported_score and abs(reported_score) != float("inf")) else 1.0
        write_result("pass", final_score, metrics, f"VERIFIED [math-counterexample@v1]: {msg}")
    else:
        write_result("fail", 0.0, {**metrics, "stage_failed": "witness_verification"}, f"REJECTED [math-counterexample@v1]: {msg}")


if __name__ == "__main__":
    main()
