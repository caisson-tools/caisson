#!/usr/bin/env python3
"""
deploy/modal_worker.py — Drop-in Modal Starter Verifier Sandbox Worker (Workstream E1)

Runs Lean compilation and kernel replay in separate single-use, network-isolated
Modal containers with read-only Mathlib artifacts baked in or mounted from a Volume.

Deploy once:
    modal secret create caisson-modal-secret CAISSON_MODAL_AUTH_TOKEN=<random_hex>
    modal deploy deploy/modal_worker.py

Then set in deploy/.env.prod:
    CAISSON_SANDBOX_BACKEND=modal
    CAISSON_MODAL_WEBHOOK_URL=https://<workspace>--caisson-verifier-worker-dispatch-verification.modal.run
    CAISSON_MODAL_AUTH_TOKEN=<random_hex>
"""

import base64
import gzip
import hashlib
import hmac
import io
import json
import os
import re
import subprocess
import tarfile
import tempfile
import uuid
from pathlib import Path

import modal

app = modal.App("caisson-verifier-worker")

mathlib_cache_vol = modal.Volume.from_name("caisson-mathlib-cache", create_if_missing=True)
proof_transfer = modal.Volume.from_name("caisson-proof-transfer", create_if_missing=True)
# Independent budgets for kernel input and transport. The zeta proof needs
# 378 MiB unpacked and 78 MiB on the wire.
REPLAY_LIMIT = 512 * 1024 * 1024
TRANSFER_LIMIT = 129 * 1024 * 1024

lean_image = (
    modal.Image.from_dockerfile("verifiers/math-lean4/Dockerfile", context_dir="verifiers/math-lean4", add_python="3.12").entrypoint([])
    if Path("verifiers/math-lean4/Dockerfile").exists()
    else modal.Image.debian_slim(python_version="3.12")
)

# A prepared pilot cache can be baked into the image to avoid small-file
# latency during Lake's offline dependency checks and kernel replay.
cache_archive = os.environ.get("CAISSON_MODAL_CACHE_ARCHIVE")
if cache_archive and modal.is_local():
    lock = json.loads(Path("env/environment-lock.json").read_text())["environment_lock_hash"]
    if not re.fullmatch(r"[a-f0-9]{64}", lock):
        raise ValueError("Invalid pilot environment lock")
    cache_path = f"/opt/caisson-cache/{lock}"
    lean_image = (
        lean_image.dockerfile_commands("USER root")
        .add_local_file(cache_archive, "/tmp/caisson-math-cache.tar.gz", copy=True)
        .dockerfile_commands(
            f"RUN mkdir -p {cache_path} && tar --no-same-owner -xzf /tmp/caisson-math-cache.tar.gz -C {cache_path}"
            f" && test -f {cache_path}/.lake/packages/mathlib/.lake/build/lib/lean/Mathlib/Analysis/SpecialFunctions/Pow/Complex.olean"
            f' && for package in {cache_path}/.lake/packages/*; do git config --system --add safe.directory "$package"; done'
            f" && chmod -R a=rX {cache_path} && rm /tmp/caisson-math-cache.tar.gz",
            "USER 65532:65532",
        )
    )

node_ts_image = (
    modal.Image.from_dockerfile("verifiers/node-ts-repo/Dockerfile", context_dir="verifiers/node-ts-repo", add_python="3.12").entrypoint([])
    if Path("verifiers/node-ts-repo/Dockerfile").exists()
    else modal.Image.from_registry("node:22-slim", add_python="3.12")
)

# Bake a read-only verifier-owned node_modules cache keyed by the exact
# workspace environment_lock_hash used by scripts/seed-self-assembly.ts.
if Path("package.json").exists() and modal.is_local():
    pkg_bytes = Path("package.json").read_bytes()
    lock_file = Path("package-lock.json")
    lock_bytes = lock_file.read_bytes() if lock_file.exists() else pkg_bytes
    node_lock = hashlib.sha256(
        b"node:22\n" + pkg_bytes + b"\n" + hashlib.sha256(lock_bytes).hexdigest().encode()
    ).hexdigest()
    node_cache = f"/opt/caisson-cache/{node_lock}"
    node_ts_image = node_ts_image.dockerfile_commands("USER root").add_local_file(
        "package.json", f"{node_cache}/package.json", copy=True
    )
    if lock_file.exists():
        node_ts_image = node_ts_image.add_local_file(
            "package-lock.json", f"{node_cache}/package-lock.json", copy=True
        )
    node_ts_image = node_ts_image.dockerfile_commands(
        f"RUN cd {node_cache} && (npm ci --no-audit --no-fund || npm install --no-audit --no-fund)"
        f" && chmod -R a=rX {node_cache}",
        "USER 65532:65532",
    )

counterexample_py_image = (
    modal.Image.from_dockerfile(
        "verifiers/counterexample-py/Dockerfile",
        context_dir="verifiers/counterexample-py",
        add_python="3.12",
    ).entrypoint([])
    if Path("verifiers/counterexample-py/Dockerfile").exists()
    else modal.Image.debian_slim(python_version="3.12").add_local_file(
        "verifiers/counterexample-py/run.py", "/verifier/run.py", copy=True
    )
)

foundry_evm_image = (
    modal.Image.from_dockerfile(
        "packs/foundry-evm/verifier/Dockerfile",
        context_dir="packs/foundry-evm/verifier",
        add_python="3.12",
    ).entrypoint([])
    if Path("packs/foundry-evm/verifier/Dockerfile").exists()
    else modal.Image.debian_slim(python_version="3.12").add_local_file(
        "packs/foundry-evm/verifier/run.py", "/verifier/run.py", copy=True
    )
)


def _extract_bundle_safely(bundle_tar_b64: str, dest_dir: Path) -> None:
    raw = base64.b64decode(bundle_tar_b64)
    dest_resolved = dest_dir.resolve()
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
        def input_filter(member, destination):
            if not (member.isfile() or member.isdir()):
                raise ValueError(f"Unsupported file type in input bundle: {member.name}")
            target = (dest_dir / member.name).resolve()
            if not target.is_relative_to(dest_resolved):
                raise ValueError(f"Path traversal blocked: {member.name}")
            checked = tarfile.data_filter(member, destination)
            return checked.replace(
                uid=None, gid=None, uname=None, gname=None,
                mode=0o755 if member.isdir() or member.mode & 0o111 else 0o644,
            )

        tf.extractall(dest_dir, filter=input_filter)


def _run_verifier_subprocess(cmd: list[str], bundle_tar_b64: str, timeout_sec: int = 120,
                             candidate_export: Path | None = None) -> dict:
    with tempfile.TemporaryDirectory(prefix="caisson-modal-", dir="/tmp") as work_root:
        root = Path(work_root)
        input_dir = root / "input"
        tmp_dir = root / "tmp"
        output_file = root / "output" / "result.json"
        input_dir.mkdir(parents=True, exist_ok=True)
        tmp_dir.mkdir(parents=True, exist_ok=True)
        output_file.parent.mkdir(parents=True, exist_ok=True)

        _extract_bundle_safely(bundle_tar_b64, input_dir)
        # Modal starts a privileged supervisor even when the Dockerfile sets USER.
        # Only the scratch and output directories belong to the verifier process.
        root.chmod(0o711)
        input_dir.chmod(0o755)
        for writable in (tmp_dir, output_file.parent):
            os.chown(writable, 65532, 65532)
            writable.chmod(0o700)
        if candidate_export is not None:
            if candidate_export.stat().st_size > TRANSFER_LIMIT:
                raise ValueError("Compressed proof export exceeds the transfer limit")
            export_path = tmp_dir / "solution.export"
            with gzip.open(candidate_export, "rb") as stream, export_path.open("xb") as dest:
                while chunk := stream.read(1024 * 1024):
                    if dest.tell() + len(chunk) > REPLAY_LIMIT:
                        raise ValueError("Proof export exceeds the replay limit")
                    dest.write(chunk)
                if not dest.tell():
                    raise ValueError("Empty proof export")
            export_path.chmod(0o444)
        manifest = json.loads((input_dir / "manifest.json").read_text(encoding="utf-8"))
        lock_hash = manifest["environment_lock_hash"]
        if not re.fullmatch(r"[a-f0-9]{64}", lock_hash):
            raise ValueError("Invalid environment lock hash")
        image_cache = Path("/opt/caisson-cache") / lock_hash
        cache_dir = image_cache if image_cache.is_dir() else Path("/work/env_cache") / lock_hash
        env = {
            "PATH": os.environ["PATH"],
            "HOME": str(tmp_dir),
            "TMPDIR": str(tmp_dir),
            "CAISSON_WORK_INPUT": str(input_dir),
            "CAISSON_WORK_TMP": str(tmp_dir),
            "CAISSON_WORK_OUTPUT": str(output_file),
            "CAISSON_ENV_CACHE": str(cache_dir),
            "CAISSON_REPLAY_LIMIT_BYTES": str(REPLAY_LIMIT),
            "CAISSON_TRANSFER_LIMIT_BYTES": str(TRANSFER_LIMIT),
            "CAISSON_COMPARATOR_TIMEOUT_SEC": str(max(90, timeout_sec - 20)),
        }
        proc = subprocess.run(
            ["/usr/bin/setpriv", "--reuid=65532", "--regid=65532", "--clear-groups",
             "--no-new-privs", "--", *cmd],
            cwd=tmp_dir,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
        )

        # Both canonical verifiers emit their final result on stdout.
        raw = proc.stdout.strip()
        try:
            parsed = json.loads(raw)
        except Exception:
            return {
                "status": "error",
                "score": 0.0,
                "metrics": {"backend": "modal", "exit_code": proc.returncode},
                "logs": f"Malformed verifier output. stderr: {proc.stderr[:4000]}",
                "deterministic": True,
            }

        # Doc 04 v1.1 invariant: non-zero exit can NEVER result in "pass"
        if proc.returncode != 0 and (parsed.get("status") == "pass" or "export_gzip_base64" in parsed):
            return {
                "status": "error",
                "score": 0.0,
                "metrics": {"backend": "modal", "exit_code": proc.returncode},
                "logs": "Invalid verifier exit/status combination (non-zero exit with pass).",
                "deterministic": True,
            }
        return parsed


@app.function(
    image=lean_image,
    cpu=4.0,
    memory=8192,
    timeout=240,
    block_network=True,
    restrict_modal_access=True,
    single_use_containers=True,
    volumes={"/work/env_cache": mathlib_cache_vol.read_only()},
)
def compile_math_lean4(bundle_tar_b64: str):
    result = _run_verifier_subprocess(["python3", "/verifier/run.py", "--export-solution"],
                                      bundle_tar_b64, timeout_sec=200)
    if result.get("status") in ("fail", "error"):
        yield result
        return
    encoded = result["export_gzip_base64"]
    # Small generator messages use Modal's function return channel without blob access.
    for start in range(0, len(encoded), 256 * 1024):
        yield base64.b64decode(encoded[start:start + 256 * 1024], validate=True)


@app.cls(
    image=lean_image, cpu=4.0, memory=8192, timeout=300, block_network=True,
    restrict_modal_access=True, single_use_containers=True,
    volumes={"/work/env_cache": mathlib_cache_vol.read_only(), "/proof-transfer": proof_transfer.read_only()},
)
class ProofReplay:
    # A unique parameter creates a new pool after the export has been committed.
    # Its first mount therefore includes this proof, even if older pools are warm.
    transfer_id: str = modal.parameter()

    @modal.method()
    def verify(self, bundle_tar_b64: str) -> dict:
        if not re.fullmatch(r"[a-f0-9]{32}", self.transfer_id):
            raise ValueError("Invalid proof transfer ID")
        return _run_verifier_subprocess(["python3", "/verifier/run.py", "--check-export"],
                                        bundle_tar_b64, timeout_sec=260,
                                        candidate_export=Path("/proof-transfer") / self.transfer_id)


def check_math_bundle(bundle_tar_b64: str) -> dict:
    transfer_id = uuid.uuid4().hex
    with tempfile.TemporaryFile() as compressed:
        for item in compile_math_lean4.remote_gen(bundle_tar_b64):
            if isinstance(item, dict) and item.get("status") in ("fail", "error"):
                return item
            if not isinstance(item, bytes) or compressed.tell() + len(item) > TRANSFER_LIMIT:
                raise ValueError("Invalid proof export chunk")
            compressed.write(item)
        if not compressed.tell():
            raise ValueError("Empty proof export")
        compressed.seek(0)
        path = "/" + transfer_id
        with proof_transfer.batch_upload() as batch:
            batch.put_file(compressed, path, mode=0o444)
        try:
            return ProofReplay(transfer_id=transfer_id).verify.remote(bundle_tar_b64)
        finally:
            proof_transfer.remove_file(path)


@app.function(
    image=node_ts_image,
    cpu=2.0,
    memory=4096,
    timeout=180,
    block_network=True,
    restrict_modal_access=True,
    single_use_containers=True,
    volumes={"/work/env_cache": mathlib_cache_vol.read_only()},
)
def verify_node_ts_repo(bundle_tar_b64: str) -> dict:
    return _run_verifier_subprocess(["node", "/verifier/verify.mjs"], bundle_tar_b64, timeout_sec=170)


@app.function(
    image=counterexample_py_image,
    cpu=2.0,
    memory=2048,
    timeout=120,
    block_network=True,
    restrict_modal_access=True,
    single_use_containers=True,
)
def verify_counterexample_py(bundle_tar_b64: str) -> dict:
    return _run_verifier_subprocess(["python3", "/verifier/run.py"], bundle_tar_b64, timeout_sec=90)


@app.function(
    image=foundry_evm_image,
    cpu=2.0,
    memory=4096,
    timeout=210,
    block_network=True,
    restrict_modal_access=True,
    single_use_containers=True,
)
def verify_foundry_evm(bundle_tar_b64: str) -> dict:
    return _run_verifier_subprocess(["python3", "/verifier/run.py"], bundle_tar_b64, timeout_sec=180)


SUPPORTED_MODAL_VERIFIERS = ("math-lean4", "node-ts-repo", "counterexample-py", "foundry-evm")


def _normalize_verifier_kind(raw_kind: str) -> str:
    kind = (raw_kind or "").strip().lower()
    if kind in ("counterexample-py", "math-counterexample", "math-counterexample@v1"):
        return "counterexample-py"
    if kind in ("foundry-evm", "foundry-evm@v1", "foundry"):
        return "foundry-evm"
    return kind


@app.function(
    image=modal.Image.debian_slim(python_version="3.12").pip_install("fastapi[standard]"),
    secrets=[modal.Secret.from_name("caisson-modal-secret")],
    timeout=600,
)
@modal.asgi_app()
def dispatch_verification():
    from fastapi import FastAPI, Header, HTTPException

    api = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @api.post("/")
    def dispatch(payload: dict, authorization: str = Header(default="")) -> dict:
        expected = os.environ.get("CAISSON_MODAL_AUTH_TOKEN", "")
        if not expected or not hmac.compare_digest(authorization.encode(), f"Bearer {expected}".encode()):
            raise HTTPException(status_code=401, detail="Unauthorized")
        kind = _normalize_verifier_kind(str(payload.get("verifier_kind") or ""))
        bundle_b64 = payload["bundle_tar_b64"]
        if kind == "node-ts-repo":
            return verify_node_ts_repo.remote(bundle_b64)
        if kind == "math-lean4":
            return check_math_bundle(bundle_b64)
        if kind == "counterexample-py":
            return verify_counterexample_py.remote(bundle_b64)
        if kind == "foundry-evm":
            return verify_foundry_evm.remote(bundle_b64)
        raise HTTPException(
            status_code=400,
            detail=(
                f"UNSUPPORTED_MODAL_VERIFIER: Unsupported verifier_kind '{kind or '(empty)'}'. "
                f"Hosted Modal only supports: {', '.join(SUPPORTED_MODAL_VERIFIERS)}. "
                "Use self-hosted Docker/gVisor or a BYOV webhook verifier for other packs."
            ),
        )

    return api


@app.local_entrypoint()
def run_verification_cli(verifier_kind: str = "", bundle_b64: str = "") -> None:
    kind = _normalize_verifier_kind(verifier_kind)
    if kind == "node-ts-repo":
        res = verify_node_ts_repo.remote(bundle_b64)
    elif kind == "math-lean4":
        res = check_math_bundle(bundle_b64)
    elif kind == "counterexample-py":
        res = verify_counterexample_py.remote(bundle_b64)
    elif kind == "foundry-evm":
        res = verify_foundry_evm.remote(bundle_b64)
    else:
        res = {
            "status": "error",
            "deterministic": True,
            "score": 0.0,
            "metrics": {
                "backend": "modal_cli",
                "error_code": "UNSUPPORTED_MODAL_VERIFIER",
                "requested_verifier": kind or "(empty)",
                "supported_modal_verifiers": list(SUPPORTED_MODAL_VERIFIERS),
            },
            "logs": (
                f"UNSUPPORTED_MODAL_VERIFIER: Unsupported verifier_kind '{kind or '(empty)'}'. "
                f"Hosted Modal only supports: {', '.join(SUPPORTED_MODAL_VERIFIERS)}."
            ),
        }
    print(json.dumps(res))
