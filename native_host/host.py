"""Bidirectional Chrome/Edge/Brave Native Messaging host relaying stdio <-> user-restricted Named Pipe."""

from __future__ import annotations

import json
import os
import re
import struct
import sys
import threading
import time
from typing import Any, BinaryIO

from spacewalk.ipc.named_pipe import (
    MAX_HOST_TO_EXT_BYTES,
    NamedPipeClient,
    default_pipe_name,
)


_EXT_ORIGIN_RE = re.compile(r"^chrome-extension://[a-p]{32}/$")


def read_native_message(stream: BinaryIO) -> dict[str, Any] | None:
    """Read one 4-byte length-prefixed JSON message from stdin."""
    header = stream.read(4)
    if not header:
        return None
    if len(header) < 4:
        raise EOFError("Truncated native messaging header")
    (length,) = struct.unpack("<I", header)
    raw = stream.read(length)
    if len(raw) < length:
        raise EOFError("Truncated native messaging body")
    return json.loads(raw.decode("utf-8"))


def write_native_message(stream: BinaryIO, payload: dict[str, Any]) -> None:
    """Write one 4-byte length-prefixed JSON message to stdout (enforcing Chrome's 1 MB cap)."""
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if len(raw) > MAX_HOST_TO_EXT_BYTES:
        raise ValueError(
            f"Native host response ({len(raw)} bytes) exceeds Chrome 1 MB limit ({MAX_HOST_TO_EXT_BYTES})"
        )
    stream.write(struct.pack("<I", len(raw)))
    stream.write(raw)
    stream.flush()


def verify_caller_origin(argv: list[str], allowed_extension_ids: set[str] | None) -> bool:
    """Verify the calling extension origin passed by Chrome/Edge/Brave against the allowlist."""
    if not allowed_extension_ids:
        return True
    for arg in argv[1:]:
        if arg.startswith("chrome-extension://"):
            if not _EXT_ORIGIN_RE.match(arg):
                return False
            ext_id = arg.split("://", 1)[1].rstrip("/")
            return ext_id in allowed_extension_ids
    return False


def relay_once(
    stdin: BinaryIO,
    stdout: BinaryIO,
    client: NamedPipeClient,
) -> bool:
    """Relay a single synchronous native messaging request/response pair. Returns False on EOF."""
    msg = read_native_message(stdin)
    if msg is None:
        return False
    try:
        response = client.request(msg)
    except Exception as exc:
        response = {"ok": False, "error": f"Spacewalk app unreachable on pipe: {exc}"}
    write_native_message(stdout, response)
    return True


def run_bidirectional_relay(
    stdin: BinaryIO,
    stdout: BinaryIO,
    pipe_name: str,
) -> None:
    """Run full-duplex relay: forwards extension events/results to pipe AND polls pipe for Spacewalk commands."""
    stdout_lock = threading.Lock()
    pipe_lock = threading.Lock()
    stop_event = threading.Event()
    client = NamedPipeClient(pipe_name=pipe_name)

    def _pipe_request(payload: dict[str, Any]) -> dict[str, Any]:
        with pipe_lock:
            return client.request(payload)

    def _poll_loop() -> None:
        while not stop_event.is_set():
            try:
                resp = _pipe_request({"type": "poll_command", "timeout_sec": 0.15})
                cmd = resp.get("command")
                if cmd is not None:
                    with stdout_lock:
                        write_native_message(stdout, cmd)
            except Exception:
                # Spacewalk app may not be running yet; retry gently
                stop_event.wait(0.5)

    poller = threading.Thread(target=_poll_loop, name="spacewalk-native-poll", daemon=True)
    poller.start()

    try:
        while not stop_event.is_set():
            msg = read_native_message(stdin)
            if msg is None:
                break
            try:
                resp = _pipe_request(msg)
            except Exception as exc:
                resp = {"ok": False, "error": f"Spacewalk app unreachable on pipe: {exc}"}
            # Only echo back responses for non-command_result messages (e.g., ping/kill_switch)
            if msg.get("type") != "command_result":
                with stdout_lock:
                    write_native_message(stdout, resp)
    finally:
        stop_event.set()
        poller.join(timeout=1.5)


def main() -> None:
    allowed_env = os.environ.get("SPACEWALK_ALLOWED_EXTENSION_IDS", "").strip()
    allowed_ids = {s.strip() for s in allowed_env.split(",") if s.strip()} if allowed_env else None
    if not verify_caller_origin(sys.argv, allowed_ids):
        write_native_message(
            sys.stdout.buffer,
            {"ok": False, "error": "Caller extension origin is not allowlisted."},
        )
        sys.exit(1)

    pipe_name = os.environ.get("SPACEWALK_PIPE_NAME") or default_pipe_name()
    run_bidirectional_relay(sys.stdin.buffer, sys.stdout.buffer, pipe_name)


if __name__ == "__main__":
    main()
