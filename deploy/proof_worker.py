#!/usr/bin/env python3
"""Private worker for VulnMart's isolated command-injection lesson.

Only this container performs the intentionally vulnerable Low/Medium lookup.
It has no network, database credentials, host filesystem mounts, or writable
application filesystem. Requests arrive through a private Unix socket.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import selectors
import signal
import socket
import socketserver
import stat
import subprocess
import time
from typing import Any

SOCKET_PATH = "/run/vulnmart-lab/proof.sock"
FIXTURE_PATH = str(Path(__file__).with_name("shipments.txt"))
MAX_REQUEST = 1024
MAX_OUTPUT = 2048
READ_TIMEOUT = 2.0
COMMAND_TIMEOUT = 8.0


def failure(code: str) -> dict[str, Any]:
    return {"executed": False, "error": code}


def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def run_bounded(command: list[str], *, shell: bool) -> dict[str, Any]:
    """Run a command with bounded runtime and drained/capped stdout."""
    try:
        process = subprocess.Popen(
            command,
            shell=shell,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            cwd="/",
            env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"},
            start_new_session=True,
            close_fds=True,
        )
    except OSError:
        return failure("process_unavailable")

    assert process.stdout is not None
    output = bytearray()
    timed_out = False
    deadline = time.monotonic() + COMMAND_TIMEOUT

    try:
        os.set_blocking(process.stdout.fileno(), False)
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    break
                events = selector.select(min(remaining, 0.15))
                for key, _ in events:
                    try:
                        chunk = os.read(key.fd, 4096)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        try:
                            selector.unregister(key.fileobj)
                        except Exception:
                            pass
                        continue
                    if len(output) < MAX_OUTPUT:
                        output.extend(chunk[: MAX_OUTPUT - len(output)])
                if process.poll() is not None and not selector.get_map():
                    break
                if process.poll() is not None and not events:
                    # Drain any buffered bytes after process exit.
                    try:
                        chunk = os.read(process.stdout.fileno(), 4096)
                    except (BlockingIOError, OSError):
                        chunk = b""
                    if chunk and len(output) < MAX_OUTPUT:
                        output.extend(chunk[: MAX_OUTPUT - len(output)])
                    elif not chunk:
                        break
    finally:
        if timed_out:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        try:
            process.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
        process.stdout.close()

    stdout = output.decode("utf-8", errors="replace")
    return {
        "executed": True,
        "stdout": stdout,
        "exit_code": process.returncode if not timed_out else 124,
        "timed_out": timed_out,
        "output_truncated": len(output) >= MAX_OUTPUT,
    }


def safe_target_lookup(target: str) -> dict[str, Any]:
    if re.fullmatch(r"VM-DEMO-[0-9]{4}", target) is None:
        return failure("invalid_target")
    return run_bounded(
        ["/usr/bin/grep", "-F", "--", target, FIXTURE_PATH],
        shell=False,
    )


def handle_request(line: bytes) -> dict[str, Any]:
    if len(line) > MAX_REQUEST or not line.endswith(b"\n"):
        return failure("invalid_request_size")
    try:
        request = json.loads(
            line.decode("utf-8", errors="strict"),
            object_pairs_hook=unique_object,
        )
    except (ValueError, UnicodeError, RecursionError):
        return failure("invalid_json")

    if (
        type(request) is not dict
        or request.keys() != {"tracking", "mode"}
        or type(request["tracking"]) is not str
        or type(request["mode"]) is not str
        or len(request["tracking"].encode("utf-8")) > 96
        or re.search(r"[\x00-\x1f\x7f]", request["tracking"]) is not None
        or request["mode"] not in {"low", "medium", "hard"}
    ):
        return failure("invalid_request")

    target = request["tracking"].strip()
    mode = request["mode"]

    if mode == "hard":
        result = safe_target_lookup(target)
    elif mode == "medium":
        # Partial mitigation. Common command separators are rejected in both
        # layers, while other shell syntax still reaches the flawed call.
        if re.search(r"[;&|]", target) is not None:
            return failure("blocked_separator")
        command = f"/usr/bin/grep -F -- {target} < {FIXTURE_PATH}"
        result = run_bounded(["/bin/sh", "-c", command], shell=False)
    else:
        # Intentionally vulnerable training path. The public tracking value is
        # interpolated into a shell command. Container isolation is the boundary.
        command = f"/usr/bin/grep -F -- {target} < {FIXTURE_PATH}"
        result = run_bounded(["/bin/sh", "-c", command], shell=False)

    if result.get("executed") is not True:
        return result

    result["mode"] = mode
    return result


class ProofHandler(socketserver.StreamRequestHandler):
    timeout = READ_TIMEOUT

    def handle(self) -> None:
        try:
            line = self.rfile.readline(MAX_REQUEST + 1)
            result = handle_request(line)
            encoded = json.dumps(result, separators=(",", ":")).encode("utf-8")
            if len(encoded) > MAX_REQUEST * 16:
                result = failure("response_too_large")
                encoded = json.dumps(result, separators=(",", ":")).encode("ascii")
            self.wfile.write(encoded + b"\n")
        except (TimeoutError, BrokenPipeError, ConnectionError, OSError):
            return


class ThreadingUnixStreamServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    block_on_close = False
    request_queue_size = 12
    workers = __import__("threading").BoundedSemaphore(4)

    def process_request(self, request: socket.socket, client_address: str) -> None:
        self.workers.acquire()
        try:
            super().process_request(request, client_address)
        except Exception:
            self.workers.release()
            raise

    def process_request_thread(self, request: socket.socket, client_address: str) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.workers.release()


def remove_stale_socket(path: Path) -> None:
    try:
        original = path.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(original.st_mode) or original.st_uid != os.getuid():
        raise RuntimeError("proof socket path is not an owned socket")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
        probe.settimeout(0.2)
        try:
            probe.connect(str(path))
        except ConnectionRefusedError:
            current = path.lstat()
            if (original.st_dev, original.st_ino) != (current.st_dev, current.st_ino):
                raise RuntimeError("proof socket changed during startup")
            path.unlink()
        else:
            raise RuntimeError("another proof worker is listening")


def serve(socket_path: str) -> None:
    path = Path(socket_path)
    os.umask(0o117)
    remove_stale_socket(path)
    server = ThreadingUnixStreamServer(str(path), ProofHandler)
    identity = path.lstat()
    try:
        path.chmod(0o660)
        with server:
            server.serve_forever(poll_interval=0.2)
    finally:
        try:
            current = path.lstat()
            if (identity.st_dev, identity.st_ino) == (current.st_dev, current.st_ino):
                path.unlink()
        except FileNotFoundError:
            pass
        server.server_close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket", default=SOCKET_PATH)
    options = parser.parse_args()

    def stop(_signum: int, _frame: Any) -> None:
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        serve(options.socket)
    except (OSError, RuntimeError) as error:
        print(f"proof worker startup failed: {error}")
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
