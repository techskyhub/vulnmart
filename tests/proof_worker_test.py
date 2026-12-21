#!/usr/bin/env python3
"""Behavior and boundary tests for the isolated local command-injection worker."""
from __future__ import annotations

import errno
import importlib.util
import json
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

WORKER = Path(__file__).resolve().parents[1] / "deploy" / "proof_worker.py"
SPEC = importlib.util.spec_from_file_location("proof_worker", WORKER)
assert SPEC is not None and SPEC.loader is not None
proof_worker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(proof_worker)


def encode(value: object) -> bytes:
    return json.dumps(value).encode("utf-8") + b"\n"


class WorkerBehaviorTests(unittest.TestCase):
    def test_low_executes_shell_interpolation_and_returns_real_output(self) -> None:
        request = encode({
            "tracking": "VM-DEMO-1001; /usr/bin/id",
            "mode": "low",
        })
        result = proof_worker.handle_request(request)
        self.assertTrue(result["executed"])
        self.assertIn("uid=", result["stdout"])
        self.assertEqual(result["mode"], "low")

    def test_medium_blocks_common_separators(self) -> None:
        request = encode({
            "tracking": "VM-DEMO-1001; /usr/bin/id",
            "mode": "medium",
        })
        self.assertEqual(
            proof_worker.handle_request(request),
            {"executed": False, "error": "blocked_separator"},
        )

    def test_medium_partial_filter_leaves_shell_substitution(self) -> None:
        request = encode({
            "tracking": "VM-DEMO-1001$(/usr/bin/sleep 1)",
            "mode": "medium",
        })
        before = time.monotonic()
        result = proof_worker.handle_request(request)
        elapsed = time.monotonic() - before
        self.assertTrue(result["executed"])
        self.assertGreaterEqual(elapsed, 0.8)

    def test_hard_uses_argument_vector_without_shell(self) -> None:
        request = encode({"tracking": "VM-DEMO-1001", "mode": "hard"})
        with mock.patch.object(proof_worker.subprocess, "Popen", wraps=subprocess.Popen) as popen:
            result = proof_worker.handle_request(request)
        self.assertTrue(result["executed"])
        self.assertIn("VM-DEMO-1001", result["stdout"])
        self.assertEqual(popen.call_args.args[0], [
            "/usr/bin/grep", "-F", "--", "VM-DEMO-1001", proof_worker.FIXTURE_PATH,
        ])
        self.assertFalse(popen.call_args.kwargs["shell"])

    def test_input_limits_and_invalid_mode(self) -> None:
        cases = [
            b"",
            b"missing newline",
            encode({"tracking": "A" * 97, "mode": "low"}),
            encode({"tracking": "VM-DEMO-1001\n/usr/bin/id", "mode": "low"}),
            encode({"tracking": "VM-DEMO-1001", "mode": "other"}),
            encode({"tracking": "VM-DEMO-1001", "mode": "low", "extra": 1}),
        ]
        for request in cases:
            with self.subTest(request=request[:60]):
                result = proof_worker.handle_request(request)
                self.assertFalse(result["executed"])

    def test_runtime_and_output_are_bounded(self) -> None:
        with mock.patch.object(proof_worker, "COMMAND_TIMEOUT", 0.15):
            request = encode({
                "tracking": "VM-DEMO-1001; /usr/bin/sleep 2",
                "mode": "low",
            })
            before = time.monotonic()
            result = proof_worker.handle_request(request)
            elapsed = time.monotonic() - before
        self.assertTrue(result["executed"])
        self.assertTrue(result["timed_out"])
        self.assertLess(elapsed, 2.0)


class UnixSocketTests(unittest.TestCase):
    def test_socket_protocol_and_permissions(self) -> None:
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM):
                pass
        except PermissionError as error:
            if error.errno in (errno.EPERM, errno.EACCES):
                self.skipTest("this environment forbids Unix sockets")
            raise
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "proof.sock"
            worker = subprocess.Popen(
                [sys.executable, "-B", str(WORKER), "--socket", str(path)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            try:
                deadline = time.monotonic() + 5.0
                while not path.exists() and worker.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue(path.exists(), "worker did not create socket")
                while stat.S_IMODE(path.stat().st_mode) != 0o660 and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o660)

                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                    client.settimeout(3)
                    client.connect(str(path))
                    client.sendall(encode({
                        "tracking": "VM-DEMO-1001; /usr/bin/id",
                        "mode": "low",
                    }))
                    with client.makefile("rb") as stream:
                        response = json.loads(stream.readline())
                self.assertTrue(response["executed"])
                self.assertIn("uid=", response["stdout"])
            finally:
                worker.terminate()
                worker.communicate(timeout=5)
            self.assertEqual(worker.returncode, 0)
            self.assertFalse(path.exists(), "worker failed to clean up its socket")


if __name__ == "__main__":
    unittest.main(verbosity=2)
