#!/usr/bin/env python3
"""math-lean4@v1 canonical BYOV oci_container verifier (Stage 1 + Stage 2 Mode 2B)."""
import base64
import gzip
import json
import os
import re
try:
    import resource
except ImportError:  # Windows host running Stage 1 unit tests
    resource = None
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

INPUT_DIR = Path(os.environ.get("CAISSON_WORK_INPUT", "/work/input"))
CACHE_DIR = Path(os.environ.get("CAISSON_ENV_CACHE", "/work/env_cache"))
TMP_DIR = Path(os.environ.get("CAISSON_WORK_TMP", "/work/tmp"))
OUTPUT_FILE = Path(os.environ.get("CAISSON_WORK_OUTPUT", "/work/output/result.json"))

DEFAULT_ALLOWED_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}

BANNED_PATTERNS = [
    ("sorry", re.compile(r"\bsorry\b")),
    ("admit", re.compile(r"\badmit\b")),
    ("axiom", re.compile(r"(?m)^\s*(?:private\s+|protected\s+)?axiom\b")),
    ("unsafe", re.compile(r"\bunsafe\b")),
    ("implemented_by", re.compile(r"\bimplemented_by\b")),
    ("extern_attr", re.compile(r"@\[[^\]]*\bextern\b")),
    ("open_private", re.compile(r"\bopen\s+private\b")),
    ("debug_option", re.compile(r"\bset_option\s+debug\.")),
    ("elab_env_mutation", re.compile(r"\bLean\.Elab\.Command\b|\bmodifyEnv\b|\baddDecl\b")),
    ("notation_override", re.compile(r"(?m)^\s*(?:local|scoped)\s+(?:notation|infix|prefix|postfix|macro)\b")),
]


def write_result(status: str, score: float, metrics: dict, logs: str) -> None:
    payload = {
        "status": status,
        "score": score,
        "metrics": metrics,
        "logs": logs[:65536],
        "verifier_version": "math-lean4@v1.0.0",
        "deterministic": True,
    }
    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_FILE.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(json.dumps(payload))
    sys.exit(0 if status == "pass" else 1)


def strip_lean_comments_and_strings(src: str) -> str:
    """Strips nested /- ... -/ block comments, -- line comments, and string literals."""
    out = []
    i, n = 0, len(src)
    block_depth = 0
    in_str = False
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if block_depth > 0:
            if ch == "/" and nxt == "-":
                block_depth += 1
                i += 2
            elif ch == "-" and nxt == "/":
                block_depth -= 1
                i += 2
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
        elif in_str:
            if ch == "\\" and i + 1 < n:
                i += 2
            elif ch == '"':
                in_str = False
                i += 1
            else:
                i += 1
        else:
            if ch == "/" and nxt == "-":
                block_depth = 1
                i += 2
            elif ch == "-" and nxt == "-":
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


def stage1_static_tripwire(lean_files: list[Path], env_lock: dict) -> tuple[bool, str]:
    patterns = list(BANNED_PATTERNS)
    if not env_lock.get("allow_native_decide", False):
        patterns.append(("native_decide", re.compile(r"\bnative_decide\b")))
    if not env_lock.get("allow_bv_decide", False):
        patterns.append(("bv_decide", re.compile(r"\bbv_decide\b")))

    for path in lean_files:
        cleaned = strip_lean_comments_and_strings(path.read_text(encoding="utf-8"))
        for rule_name, rx in patterns:
            m = rx.search(cleaned)
            if m:
                line_no = cleaned[: m.start()].count("\n") + 1
                return False, f"REJECTED [stage_1_tripwire]: Blocked `{rule_name}` at {path.name}:{line_no}"
    return True, ""


def run_cmd(cmd: list[str], cwd: Path, env: dict, timeout: int = 30) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)


def _sanitize_lean_ident(raw: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", raw)
    return cleaned if cleaned and (cleaned[0].isalpha() or cleaned[0] == "_") else f"Dep_{cleaned}"


def mount_verified_dependencies(input_dir: Path, build_dir: Path, env_lock: dict) -> tuple[bool, list[str], str]:
    """Mounts verified `derived_from` Lean artifacts from `/work/input/deps/` as `CaissonDeps.*` modules."""
    deps_root = input_dir / "deps"
    if not deps_root.is_dir():
        return True, [], ""

    deps_resolved = deps_root.resolve()
    entries: list[tuple[str, Path]] = []
    manifest_file = deps_root / "manifest.json"

    if manifest_file.is_file():
        try:
            dep_manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
        except Exception as exc:
            return False, [], f"Invalid deps/manifest.json: {exc}"
        for item in dep_manifest:
            mounted_rel = str(item.get("mounted_path", ""))
            if not mounted_rel.endswith(".lean"):
                continue
            src = deps_root / mounted_rel
            if src.is_symlink() or not src.is_file():
                return False, [], f"Invalid dependency file: {mounted_rel}"
            resolved = src.resolve()
            if not resolved.is_relative_to(deps_resolved):
                return False, [], f"Dependency path traversal blocked: {mounted_rel}"
            art_id = str(item.get("artifact_id") or src.stem)
            entries.append((art_id, src))
    else:
        for src in sorted(deps_root.rglob("*.lean")):
            if src.is_symlink() or not src.is_file():
                return False, [], f"Symlinks are forbidden in deps/: {src.name}"
            if not src.resolve().is_relative_to(deps_resolved):
                return False, [], f"Dependency path traversal blocked: {src.name}"
            art_id = src.parent.name if src.parent != deps_root else src.stem
            entries.append((art_id, src))

    if not entries:
        return True, [], ""

    # Defense-in-depth: run Stage 1 static tripwire on mounted dependencies as well.
    ok, msg = stage1_static_tripwire([src for _, src in entries], env_lock)
    if not ok:
        return False, [], f"Mounted dependency failed static check: {msg}"

    deps_pkg_dir = build_dir / "CaissonDeps"
    deps_pkg_dir.mkdir(parents=True, exist_ok=True)
    mounted_ids: list[str] = []
    imports: list[str] = []
    seen_mods: set[str] = set()

    for art_id, src in entries:
        mod_ident = _sanitize_lean_ident(art_id)
        if mod_ident in seen_mods:
            continue
        seen_mods.add(mod_ident)
        shutil.copyfile(src, deps_pkg_dir / f"{mod_ident}.lean")
        imports.append(f"import CaissonDeps.{mod_ident}")
        mounted_ids.append(art_id)

    (build_dir / "CaissonDeps.lean").write_text("\n".join(imports) + "\n", encoding="utf-8")
    return True, mounted_ids, ""


def main() -> None:
    t0 = time.monotonic()
    args = sys.argv[1:]
    if args not in ([], ["--export-solution"], ["--check-export"]):
        write_result("error", 0.0, {}, "Invalid verifier arguments.")
    if args and (os.geteuid(), os.getegid()) != (65532, 65532):
        write_result("error", 0.0, {}, "Unexpected verifier user or group.")
    manifest = json.loads((INPUT_DIR / "manifest.json").read_text(encoding="utf-8"))
    env_lock = manifest.get("environment_lock", {})
    allowed_axioms = set(env_lock.get("allowed_axioms", DEFAULT_ALLOWED_AXIOMS))
    max_heartbeats = int(env_lock.get("max_heartbeats", 400000))

    sub_dir = INPUT_DIR / "submission"
    lean_files = sorted(sub_dir.rglob("*.lean"))
    if not lean_files:
        write_result("fail", 0.0, {"stage_failed": "stage_0"}, "No .lean source files in submission")

    ok, msg = stage1_static_tripwire(lean_files, env_lock)
    if not ok:
        write_result("fail", 0.0, {"stage_failed": "stage_1_tripwire"}, msg)

    build_dir = TMP_DIR / "build"
    build_dir.mkdir(parents=True, exist_ok=True)
    entrypoint = sub_dir / manifest.get("entrypoint", lean_files[0].relative_to(sub_dir))
    if entrypoint not in lean_files:
        write_result("fail", 0.0, {"stage_failed": "stage_0"}, "Entrypoint must be a submitted Lean file.")

    target_files = sorted((INPUT_DIR / "target").glob("*.lean"))
    if len(target_files) != 1:
        write_result("error", 0.0, {"stage_failed": "stage_2_target"}, "Expected exactly one frozen Lean target.")
    source = strip_lean_comments_and_strings(target_files[0].read_text(encoding="utf-8"))
    declarations = re.findall(r"(?m)^\s*theorem\s+([\w.]+)", source)
    namespaces = re.findall(r"(?m)^\s*namespace\s+([\w.]+)", source)
    if len(declarations) != 1 or len(namespaces) > 1:
        write_result("error", 0.0, {"stage_failed": "stage_2_target"}, "Expected a single named target theorem.")
    declaration = ".".join([*namespaces, declarations[0]])
    comparator = shutil.which("comparator")
    if comparator is None or shutil.which("lake") is None:
        write_result("error", 0.0, {"stage_failed": "stage_2_toolchain"}, "Lean Lake and Comparator are required.")

    shutil.copyfile(target_files[0], build_dir / "Challenge.lean")
    work_src = build_dir / "Solution.lean"
    mounted_deps: list[str] = []
    if args != ["--check-export"]:
        shutil.copyfile(entrypoint, work_src)
        deps_ok, mounted_deps, deps_err = mount_verified_dependencies(INPUT_DIR, build_dir, env_lock)
        if not deps_ok:
            write_result("fail", 0.0, {"stage_failed": "stage_1_deps"}, deps_err)
    lakefile = CACHE_DIR / "lakefile.toml"
    project = lakefile.read_text(encoding="utf-8") if lakefile.exists() else 'name = "caisson_verification"\n'
    deps_lib_cfg = (
        '\n[[lean_lib]]\nname = "CaissonDeps"\n'
        + f'moreLeanArgs = ["-DmaxHeartbeats={max_heartbeats}"]\n'
        if mounted_deps
        else ""
    )
    (build_dir / "lakefile.toml").write_text(
        project + deps_lib_cfg
        + '\n[[lean_lib]]\nname = "Challenge"\n'
        + f'moreLeanArgs = ["-DmaxHeartbeats={max_heartbeats}"]\n'
        + '\n[[lean_lib]]\nname = "Solution"\n'
        + f'moreLeanArgs = ["-DmaxHeartbeats={max_heartbeats}"]\n',
        encoding="utf-8",
    )
    if lakefile.exists():
        shutil.copyfile(CACHE_DIR / "lake-manifest.json", build_dir / "lake-manifest.json")
        (build_dir / ".lake").mkdir(exist_ok=True)
        (build_dir / ".lake" / "packages").symlink_to(CACHE_DIR / ".lake" / "packages", target_is_directory=True)
    (build_dir / "comparator.json").write_text(json.dumps({
        "challenge_module": "Challenge",
        "solution_module": "Solution",
        "theorem_names": [declaration],
        "permitted_axioms": sorted(allowed_axioms),
        "enable_nanoda": False,
    }), encoding="utf-8")
    command = ["lake", "env", comparator, "comparator.json"]
    export_path = TMP_DIR / "solution.export"
    if args:
        command.extend([args[0], str(export_path)])
    comparator_timeout = int(os.environ.get("CAISSON_COMPARATOR_TIMEOUT_SEC", 90))
    try:
        cmp_res = run_cmd(command, cwd=build_dir, env=os.environ, timeout=comparator_timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        write_result("error", 0.0, {"stage_failed": "stage_2_comparator"}, str(exc))
    if cmp_res.returncode != 0:
        write_result(
            "fail", 0.0, {"stage_failed": "stage_2_comparator"},
            f"Proof comparison and kernel replay failed:\n{cmp_res.stdout}\n{cmp_res.stderr}",
        )
    if args == ["--export-solution"]:
        # The Modal supervisor supplies both budgets. Older standalone callers
        # retain the original 128 MiB replay limit.
        replay_limit = int(os.environ.get("CAISSON_REPLAY_LIMIT_BYTES", 128 * 1024 * 1024))
        transfer_limit = int(os.environ.get("CAISSON_TRANSFER_LIMIT_BYTES", 129 * 1024 * 1024))
        size = export_path.stat().st_size
        if not 0 < size <= replay_limit:
            write_result("error", 0.0, {"export_bytes": size}, "Proof export outside replay size limit.")
        with tempfile.TemporaryFile(dir=TMP_DIR) as compressed:
            with export_path.open("rb") as source, gzip.GzipFile(fileobj=compressed, mode="wb", compresslevel=1) as stream:
                shutil.copyfileobj(source, stream, length=1024 * 1024)
            if compressed.tell() > transfer_limit:
                write_result("error", 0.0, {}, "Compressed proof export exceeds transfer limit.")
            compressed.seek(0)
            sys.stdout.write('{"export_gzip_base64":"')
            # Whole multiples of three concatenate without intermediate padding.
            while chunk := compressed.read(3 * 65536):
                sys.stdout.write(base64.b64encode(chunk).decode("ascii"))
            print('"}')
        return
    write_result(
        "pass",
        1.0,
        {
            "verification_mode": "isolated_export_replay" if args else "source_rebuild",
            "verifier_uid": os.geteuid(),
            "verifier_gid": os.getegid(),
            "kernel_time_ms": int((time.monotonic() - t0) * 1000),
            "target_declaration": declaration,
            "proof_lines": len(entrypoint.read_text(encoding="utf-8").splitlines()),
            "mounted_dependencies": mounted_deps,
            "comparator_peak_rss_kib": resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss if resource else 0,
        },
        "VERIFIED [math-lean4@v1]: Comparator confirmed statement equivalence, permitted axioms and kernel replay.",
    )


if __name__ == "__main__":
    main()
