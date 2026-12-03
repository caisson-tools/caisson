"""Python unit & boundary tests for U4-1: deploy/modal_worker.py foundry-evm wiring & packs/foundry-evm/verifier/run.py.

Runs cleanly on any Python 3.12 environment (with or without the Modal SDK installed by
providing a minimal stub for `modal` when absent).
"""

import base64
import contextlib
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

RUNNER_PATH = ROOT / "packs" / "foundry-evm" / "verifier" / "run.py"
DOCKERFILE_PATH = ROOT / "packs" / "foundry-evm" / "verifier" / "Dockerfile"


def _make_bundle_b64(files: dict[str, bytes]) -> str:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return base64.b64encode(buf.getvalue()).decode("ascii")


class ModalFoundryWorkerTests(unittest.TestCase):
    def test_foundry_function_isolation_and_dockerfile_offline_cache(self):
        self.assertTrue(hasattr(worker, "verify_foundry_evm"))
        self.assertIn("foundry-evm", worker.SUPPORTED_MODAL_VERIFIERS)
        if "verify_foundry_evm" in RECORDED_MODAL["functions"]:
            cfg = RECORDED_MODAL["functions"]["verify_foundry_evm"].config
            self.assertIs(cfg.get("block_network"), True)
            self.assertIs(cfg.get("restrict_modal_access"), True)
            self.assertIs(cfg.get("single_use_containers"), True)

        self.assertEqual(worker._normalize_verifier_kind("foundry-evm"), "foundry-evm")
        self.assertEqual(worker._normalize_verifier_kind("foundry-evm@v1"), "foundry-evm")
        self.assertEqual(worker._normalize_verifier_kind("foundry"), "foundry-evm")
        self.assertEqual(worker._normalize_verifier_kind("rust-kani"), "rust-kani")

        dockerfile_txt = DOCKERFILE_PATH.read_text(encoding="utf-8")
        self.assertIn("forge-std", dockerfile_txt)
        self.assertIn("/opt/caisson-foundry/lib/forge-std", dockerfile_txt)
        self.assertIn("/usr/local/bin/forge", dockerfile_txt)
        self.assertIn("/usr/local/bin/solc", dockerfile_txt)
        self.assertIn("65532:65532", dockerfile_txt)

    def test_cli_entrypoint_routes_foundry_evm_and_blocks_rust_kani(self):
        with patch.object(worker.verify_foundry_evm, "remote", return_value={"status": "pass", "score": 1.0}) as mock_remote:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                worker.run_verification_cli("foundry-evm", "ZmFrZQ==")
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

    def test_verify_foundry_evm_runs_setpriv_uid_65532_and_nonzero_exit_guard(self):
        bundle = _make_bundle_b64({
            "manifest.json": json.dumps({"environment_lock_hash": "c" * 64}).encode("utf-8"),
            "submission/test/Exploit.t.sol": b"// SPDX-License-Identifier: MIT\npragma solidity 0.8.28;\ncontract Exploit {}\n",
        })
        captured_cmds = []

        def fake_run(cmd, **kwargs):
            captured_cmds.append((cmd, kwargs))
            return subprocess.CompletedProcess(
                cmd,
                0,
                '{"status":"pass","score":1.0,"metrics":{"tests_passed":1},"logs":"ok","deterministic":true}',
                "",
            )

        real_tmpdir = tempfile.TemporaryDirectory

        def compat_tmpdir(*args, **kwargs):
            if os.name == "nt" and kwargs.get("dir") == "/tmp":
                kwargs = {**kwargs, "dir": tempfile.gettempdir()}
            return real_tmpdir(*args, **kwargs)

        invoke_local = getattr(worker.verify_foundry_evm, "local", worker.verify_foundry_evm)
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

    def test_foundry_runner_stage1_tripwire_boundaries(self):
        def run_stage1(sub_files: dict[str, str], env_lock: dict | None = None) -> tuple[int, dict]:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                in_dir = root / "input"
                (in_dir / "submission").mkdir(parents=True)
                tmp_dir = root / "tmp"
                tmp_dir.mkdir()
                out_file = root / "output" / "result.json"
                (in_dir / "manifest.json").write_text(
                    json.dumps({"environment_lock_hash": "d" * 64, "environment_lock": env_lock or {}}),
                    encoding="utf-8",
                )
                for rel, content in sub_files.items():
                    dest = in_dir / "submission" / rel
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_text(content, encoding="utf-8")

                env = {
                    **os.environ,
                    "CAISSON_WORK_INPUT": str(in_dir),
                    "CAISSON_WORK_TMP": str(tmp_dir),
                    "CAISSON_WORK_OUTPUT": str(out_file),
                    "CAISSON_VERIFIER_STAGE1_ONLY": "1",
                }
                proc = subprocess.run(
                    [sys.executable, str(RUNNER_PATH)],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                return proc.returncode, json.loads(out_file.read_text(encoding="utf-8"))

        # 1. Clean PoC contract (even mentioning banned words inside comments/strings) passes Stage 1
        clean_sol = (
            "// SPDX-License-Identifier: MIT\n"
            "pragma solidity 0.8.28;\n"
            "// Note: never call vm.ffi() or vm.assume(false)\n"
            "contract ReentrancyPoC {\n"
            '    string constant NOTE = "vm.store(address(0), 0, 0)";\n'
            "    function testExploit() external pure returns (uint256) { return 42; }\n"
            "}\n"
        )
        rc, res = run_stage1({"test/ReentrancyPoC.t.sol": clean_sol})
        self.assertEqual(rc, 0)
        self.assertEqual(res["status"], "pass")

        # 2. Reward-hacking cheatcodes are blocked
        for name, snippet in [
            ("vm_ffi", "contract Bad { function testX() external { vm.ffi(new string[](0)); } }"),
            ("vm_assume_false", "contract Bad { function testX() external { vm.assume(false); } }"),
            ("vm_store", "contract Bad { function testX() external { vm.store(address(1), bytes32(0), bytes32(0)); } }"),
            ("empty_invariant", "contract Bad { function invariant_solvency() external {} }"),
        ]:
            rc_bad, res_bad = run_stage1({"test/Bad.t.sol": snippet})
            self.assertEqual(rc_bad, 1, f"Expected failure for {name}")
            self.assertEqual(res_bad["status"], "fail")
            self.assertEqual(res_bad["metrics"]["stage_failed"], "foundry_tripwire")


if __name__ == "__main__":
    unittest.main()
