"""Python unit tests for G2-1: deploy/modal_worker.py counterexample-py wiring & verifiers/counterexample-py/run.py.

Runs cleanly on any Python 3.12 environment (with or without the Modal SDK installed by
providing a minimal stub for `modal` when absent).
"""

import base64
import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def _install_modal_stub_if_needed() -> dict:
    """Provides a lightweight inspectable stub for `modal` if not installed locally."""
    recorded: dict = {"functions": {}, "classes": {}}
    if "modal" in sys.modules:
        return recorded
    try:
        import modal  # noqa: F401
        return recorded
    except ImportError:
        pass

    stub = types.ModuleType("modal")

    class _FakeImage:
        def __init__(self, kind: str, *args, **kwargs):
            self.kind = kind
            self.args = args
            self.kwargs = kwargs
            self.commands: list = []

        @classmethod
        def from_dockerfile(cls, *args, **kwargs):
            return cls("dockerfile", *args, **kwargs)

        @classmethod
        def debian_slim(cls, *args, **kwargs):
            return cls("debian_slim", *args, **kwargs)

        @classmethod
        def from_registry(cls, *args, **kwargs):
            return cls("registry", *args, **kwargs)

        def entrypoint(self, ep):
            self.commands.append(("entrypoint", ep))
            return self

        def dockerfile_commands(self, *cmds):
            self.commands.append(("dockerfile_commands", cmds))
            return self

        def add_local_file(self, *args, **kwargs):
            self.commands.append(("add_local_file", args, kwargs))
            return self

        def pip_install(self, *args, **kwargs):
            self.commands.append(("pip_install", args, kwargs))
            return self

    class _FakeVolume:
        @classmethod
        def from_name(cls, name, **kwargs):
            inst = cls()
            inst.name = name
            return inst

        def read_only(self):
            return self

    class _FakeSecret:
        @classmethod
        def from_name(cls, name):
            inst = cls()
            inst.name = name
            return inst

    class _FakeFunctionWrapper:
        def __init__(self, fn, config):
            self.fn = fn
            self.config = config
            self.__name__ = fn.__name__

        def __call__(self, *args, **kwargs):
            return self.fn(*args, **kwargs)

        def local(self, *args, **kwargs):
            return self.fn(*args, **kwargs)

        def remote(self, *args, **kwargs):
            return self.fn(*args, **kwargs)

        def remote_gen(self, *args, **kwargs):
            return self.fn(*args, **kwargs)

    class _FakeApp:
        def __init__(self, name):
            self.name = name

        def function(self, **kwargs):
            def _dec(fn):
                wrapper = _FakeFunctionWrapper(fn, kwargs)
                recorded["functions"][fn.__name__] = wrapper
                return wrapper
            return _dec

        def cls(self, **kwargs):
            def _dec(cls_obj):
                recorded["classes"][cls_obj.__name__] = (cls_obj, kwargs)
                return cls_obj
            return _dec

        def local_entrypoint(self):
            def _dec(fn):
                return fn
            return _dec

    stub.App = _FakeApp
    stub.Image = _FakeImage
    stub.Volume = _FakeVolume
    stub.Secret = _FakeSecret
    stub.is_local = lambda: False
    stub.parameter = lambda: ""
    stub.method = lambda: (lambda fn: fn)
    stub.asgi_app = lambda: (lambda fn: fn)

    sys.modules["modal"] = stub
    return recorded


RECORDED_MODAL = _install_modal_stub_if_needed()

sys.path.insert(0, str(ROOT / "deploy"))
import modal_worker as worker  # noqa: E402

RUNNER_PATH = ROOT / "verifiers" / "counterexample-py" / "run.py"


def _make_bundle_b64(files: dict[str, bytes]) -> str:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return base64.b64encode(buf.getvalue()).decode("ascii")


class ModalCounterexampleWorkerTests(unittest.TestCase):
    def test_counterexample_function_isolation_config(self):
        # Verify the Modal worker configures isolated, zero-network, single-use containers.
        self.assertTrue(hasattr(worker, "verify_counterexample_py"))
        self.assertIn("counterexample-py", worker.SUPPORTED_MODAL_VERIFIERS)
        if "verify_counterexample_py" in RECORDED_MODAL["functions"]:
            cfg = RECORDED_MODAL["functions"]["verify_counterexample_py"].config
            self.assertIs(cfg.get("block_network"), True)
            self.assertIs(cfg.get("restrict_modal_access"), True)
            self.assertIs(cfg.get("single_use_containers"), True)

        # Normalization supports canonical and pack aliases while rejecting unsupported packs.
        self.assertEqual(worker._normalize_verifier_kind("counterexample-py"), "counterexample-py")
        self.assertEqual(worker._normalize_verifier_kind("math-counterexample"), "counterexample-py")
        self.assertEqual(worker._normalize_verifier_kind("math-counterexample@v1"), "counterexample-py")
        self.assertEqual(worker._normalize_verifier_kind("foundry-evm"), "foundry-evm")

    def test_cli_entrypoint_routes_counterexample_py_and_rejects_unsupported(self):
        with patch.object(worker.verify_counterexample_py, "remote", return_value={"status": "pass", "score": 1.0}) as mock_remote:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                worker.run_verification_cli("counterexample-py", "ZmFrZQ==")
            mock_remote.assert_called_once_with("ZmFrZQ==")
            out = json.loads(buf.getvalue())
            self.assertEqual(out["status"], "pass")

        buf_err = io.StringIO()
        with contextlib.redirect_stdout(buf_err):
            worker.run_verification_cli("rust-kani", "ZmFrZQ==")
        err_out = json.loads(buf_err.getvalue())
        self.assertEqual(err_out["status"], "error")
        self.assertEqual(err_out["metrics"]["error_code"], "UNSUPPORTED_MODAL_VERIFIER")
        self.assertEqual(
            err_out["metrics"]["supported_modal_verifiers"],
            ["math-lean4", "node-ts-repo", "counterexample-py", "foundry-evm"],
        )

    def test_verify_counterexample_py_runs_setpriv_uid_65532_and_nonzero_exit_guard(self):
        bundle = _make_bundle_b64({
            "manifest.json": json.dumps({"environment_lock_hash": "b" * 64}).encode("utf-8"),
            "target/target.cnf": b"p cnf 1 1\n1 0\n",
            "submission/witness.json": b'{"assignment":[1]}',
        })
        captured_cmds = []

        def fake_run(cmd, **kwargs):
            captured_cmds.append((cmd, kwargs))
            return subprocess.CompletedProcess(cmd, 0, '{"status":"pass","score":1.0,"metrics":{},"logs":"ok","deterministic":true}', "")

        real_tmpdir = tempfile.TemporaryDirectory

        def compat_tmpdir(*args, **kwargs):
            if os.name == "nt" and kwargs.get("dir") == "/tmp":
                kwargs = {**kwargs, "dir": tempfile.gettempdir()}
            return real_tmpdir(*args, **kwargs)

        invoke_local = getattr(worker.verify_counterexample_py, "local", worker.verify_counterexample_py)
        with patch.object(worker.tempfile, "TemporaryDirectory", side_effect=compat_tmpdir), \
                patch.object(os, "chown", create=True), \
                patch.object(worker.subprocess, "run", side_effect=fake_run):
            res = invoke_local(bundle)
        self.assertEqual(res["status"], "pass")
        self.assertEqual(len(captured_cmds), 1)
        cmd, _kwargs = captured_cmds[0]
        self.assertEqual(
            cmd,
            [
                "/usr/bin/setpriv",
                "--reuid=65532",
                "--regid=65532",
                "--clear-groups",
                "--no-new-privs",
                "--",
                "python3",
                "/verifier/run.py",
            ],
        )

        # Doc 04 v1.1 invariant: non-zero exit can NEVER produce "pass"
        def fake_nonzero_pass(cmd, **kwargs):
            return subprocess.CompletedProcess(cmd, 1, '{"status":"pass","score":1.0}', "")

        with patch.object(worker.tempfile, "TemporaryDirectory", side_effect=compat_tmpdir), \
                patch.object(os, "chown", create=True), \
                patch.object(worker.subprocess, "run", side_effect=fake_nonzero_pass):
            bad_res = invoke_local(bundle)
        self.assertEqual(bad_res["status"], "error")
        self.assertIn("non-zero exit with pass", bad_res["logs"])

    def test_extract_bundle_safely_blocks_traversal_and_symlinks(self):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            info = tarfile.TarInfo(name="../escape.txt")
            info.size = 4
            tf.addfile(info, io.BytesIO(b"evil"))
        bad_traversal = base64.b64encode(buf.getvalue()).decode("ascii")

        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                worker._extract_bundle_safely(bad_traversal, Path(tmp))

        buf_sym = io.BytesIO()
        with tarfile.open(fileobj=buf_sym, mode="w:gz") as tf:
            sym = tarfile.TarInfo(name="link.py")
            sym.type = tarfile.SYMTYPE
            sym.linkname = "/etc/passwd"
            tf.addfile(sym)
        bad_symlink = base64.b64encode(buf_sym.getvalue()).decode("ascii")

        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                worker._extract_bundle_safely(bad_symlink, Path(tmp))

    def test_real_counterexample_runner_python_sat_and_ast_tripwire(self):
        checker_py = (
            "def check_counterexample(w):\n"
            "    a, b, c, d = w['a'], w['b'], w['c'], w['d']\n"
            "    ok = (0 < a <= b <= c < d) and (a**4 + b**4 + c**4 == d**4)\n"
            "    return ok, ('matched' if ok else 'mismatch'), {'d': d}\n"
        )
        cnf = "p cnf 3 4\n1 2 0\n-1 3 0\n-2 -3 0\n1 3 0\n"

        def run_case(target_files: dict[str, str], sub_files: dict[str, str]) -> tuple[int, dict]:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                in_dir = root / "input"
                (in_dir / "target").mkdir(parents=True)
                (in_dir / "submission").mkdir(parents=True)
                tmp_dir = root / "tmp"
                tmp_dir.mkdir()
                out_file = root / "output" / "result.json"
                (in_dir / "manifest.json").write_text(
                    json.dumps({"environment_lock_hash": "a" * 64, "timeout_seconds": 15}),
                    encoding="utf-8",
                )
                for k, v in target_files.items():
                    (in_dir / "target" / k).write_text(v, encoding="utf-8")
                for k, v in sub_files.items():
                    (in_dir / "submission" / k).write_text(v, encoding="utf-8")

                env = {
                    **os.environ,
                    "CAISSON_WORK_INPUT": str(in_dir),
                    "CAISSON_WORK_TMP": str(tmp_dir),
                    "CAISSON_WORK_OUTPUT": str(out_file),
                }
                proc = subprocess.run(
                    [sys.executable, str(RUNNER_PATH)],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                return proc.returncode, json.loads(out_file.read_text(encoding="utf-8"))

        # 1. Valid Python script witness (Elkies 1988)
        rc, res = run_case(
            {"checker.py": checker_py},
            {"solve.py": "import json\nprint(json.dumps({'a':95800,'b':217519,'c':414560,'d':422481}))\n"},
        )
        self.assertEqual(rc, 0)
        self.assertEqual(res["status"], "pass")
        self.assertEqual(res["metrics"]["d"], 422481)

        # 2. Valid DIMACS CNF SAT witness
        rc_sat, res_sat = run_case({"target.cnf": cnf}, {"witness.json": json.dumps({"assignment": [1, -2, 3]})})
        self.assertEqual(rc_sat, 0)
        self.assertEqual(res_sat["status"], "pass")
        self.assertEqual(res_sat["metrics"]["unsatisfied_clauses"], 0)

        # 3. Malicious AST tripwire blocked
        rc_bad, res_bad = run_case({"checker.py": checker_py}, {"bad.py": "import os\nprint('{}')\n"})
        self.assertEqual(rc_bad, 1)
        self.assertEqual(res_bad["status"], "fail")
        self.assertEqual(res_bad["metrics"]["stage_failed"], "stage_1_ast")


if __name__ == "__main__":
    unittest.main()
