"""Run with the worker's Linux Python environment (including the Modal SDK)."""
import base64
import contextlib
import gzip
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "deploy"))
import modal_worker as worker

spec = importlib.util.spec_from_file_location("lean_runner", ROOT / "verifiers/math-lean4/run.py")
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class ReplayLimits(unittest.TestCase):
    def test_compiler_transport(self):
        # Cross two base64 write boundaries with incompressible data.
        data = os.urandom(450_001)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name in ["submission", "target"]:
                (root / name).mkdir()
                (root / name / "Proof.lean").write_text("theorem demo : True := trivial")
            (root / "manifest.json").write_text('{"entrypoint":"Proof.lean"}')
            (root / "solution.export").write_bytes(data)
            with contextlib.ExitStack() as setup:
                setup.enter_context(patch.multiple(runner, INPUT_DIR=root, CACHE_DIR=root,
                                                   TMP_DIR=root, OUTPUT_FILE=root / "result.json"))
                setup.enter_context(patch.object(sys, "argv", ["run.py", "--export-solution"]))
                setup.enter_context(patch.object(os, "geteuid", return_value=65532))
                setup.enter_context(patch.object(os, "getegid", return_value=65532))
                setup.enter_context(patch.object(runner.shutil, "which", return_value="/bin/true"))
                setup.enter_context(patch.object(runner, "run_cmd", return_value=subprocess.CompletedProcess([], 0)))
                env = {"CAISSON_TRANSFER_LIMIT_BYTES": "500000", "CAISSON_REPLAY_LIMIT_BYTES": str(len(data))}
                with patch.dict(os.environ, env), contextlib.redirect_stdout(io.StringIO()) as out:
                    runner.main()
                    encoded = json.loads(out.getvalue())["export_gzip_base64"]
                    self.assertEqual(gzip.decompress(base64.b64decode(encoded, validate=True)), data)
                for key in env:
                    with self.subTest(key=key), patch.dict(os.environ, {**env, key: "1000"}):
                        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as err:
                            runner.main()
                        self.assertNotEqual(err.exception.code, 0)
                        self.assertEqual(json.loads((root / "result.json").read_text())["status"], "error")

    def test_checker_transport(self):
        manifest = json.dumps({"environment_lock_hash": "0" * 64}).encode()
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as archive:
            entry = tarfile.TarInfo("manifest.json")
            entry.size = len(manifest)
            archive.addfile(entry, io.BytesIO(manifest))
        bundle = base64.b64encode(buf.getvalue()).decode()
        data = b"x" * (1024 * 1024 + 1)
        compressed = gzip.compress(data)
        with tempfile.TemporaryDirectory() as temp, patch.object(os, "chown"):
            path = Path(temp) / "proof.gz"
            for name, content, raw_limit, wire_limit, valid in (
                ("exact bounds", compressed, len(data), len(compressed), True),
                ("one byte over replay budget", compressed, len(data) - 1, len(compressed), False),
                ("one byte over wire budget", compressed, len(data), len(compressed) - 1, False),
                ("empty", gzip.compress(b""), len(data), len(compressed), False),
                ("truncated", compressed[:-1], len(data), len(compressed), False),
            ):
                with self.subTest(name=name), patch.multiple(worker, REPLAY_LIMIT=raw_limit, TRANSFER_LIMIT=wire_limit):
                    path.write_bytes(content)
                    def check_bytes(cmd, *, cwd, **kwargs):
                        self.assertEqual((cwd / "solution.export").read_bytes(), data)
                        return subprocess.CompletedProcess(cmd, 0, '{"status":"pass"}', "")
                    with patch.object(worker.subprocess, "run", side_effect=check_bytes) as call:
                        if valid:
                            self.assertEqual(worker._run_verifier_subprocess([], bundle, candidate_export=path)["status"], "pass")
                        else:
                            with self.assertRaises((EOFError, ValueError)):
                                worker._run_verifier_subprocess([], bundle, candidate_export=path)
                            call.assert_not_called()


if __name__ == "__main__":
    unittest.main()
