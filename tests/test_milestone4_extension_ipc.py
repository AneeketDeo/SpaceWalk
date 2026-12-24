"""Integration tests for Milestone 4 (User-restricted Named Pipe, Native Host, MV3 Extension)."""

from __future__ import annotations

import io
import json
import struct
import uuid
from pathlib import Path

import pytest

from native_host.host import (
    read_native_message,
    relay_once,
    verify_caller_origin,
    write_native_message,
)
from native_host.install_host import (
    HOST_NAME,
    build_native_manifest,
    validate_extension_id,
    write_host_files,
)
from spacewalk.browser.bridge import BrowserBridge
from spacewalk.config import SpacewalkConfig
from spacewalk.ipc.named_pipe import (
    MAX_HOST_TO_EXT_BYTES,
    NamedPipeClient,
    build_user_only_sddl,
    default_pipe_name,
    get_current_user_sid,
)
from spacewalk.policy.audit import AuditLogger
from spacewalk.policy.executor import GuardedExecutor


def test_user_sid_and_sddl_restrict_pipe_to_current_user() -> None:
    import sys

    sid = get_current_user_sid()
    if sys.platform == "win32":
        assert sid.startswith("S-1-")
    else:
        assert sid.startswith("uid-")
    sddl = build_user_only_sddl(sid)
    assert sddl == f"D:P(A;;GA;;;{sid})"


def test_native_host_origin_allowlist_and_manifest_generation(tmp_path: Path) -> None:
    good_id = "abcdefghijklmnopabcdefghijklmnop"
    assert validate_extension_id(good_id) == good_id

    # Wildcards and malformed IDs must be rejected
    with pytest.raises(ValueError):
        validate_extension_id("*")
    with pytest.raises(ValueError):
        validate_extension_id("invalid-short-id")

    manifest_path, launcher_path = write_host_files(
        output_dir=tmp_path,
        extension_ids=[good_id],
    )
    assert manifest_path.name == f"{HOST_NAME}.json"
    assert launcher_path.exists()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["allowed_origins"] == [f"chrome-extension://{good_id}/"]
    assert manifest["type"] == "stdio"

    assert verify_caller_origin(["host.py", f"chrome-extension://{good_id}/"], {good_id}) is True
    assert (
        verify_caller_origin(
            ["host.py", "chrome-extension://pppppppppppppppppppppppppppppppp/"], {good_id}
        )
        is False
    )
    assert verify_caller_origin(["host.py"], {good_id}) is False

    # Verify build_native_manifest rejects empty allowlist
    with pytest.raises(ValueError):
        build_native_manifest(extension_ids=[], launcher_path=launcher_path)


def test_native_host_stdio_relay_over_real_windows_named_pipe_and_kill_switch(tmp_path: Path) -> None:
    cfg = SpacewalkConfig(audit_log_path=tmp_path / "m4_audit.jsonl")
    executor = GuardedExecutor(config=cfg, audit_logger=AuditLogger(cfg.audit_log_path))

    pipe_name = default_pipe_name(suffix=f"test-{uuid.uuid4().hex[:8]}")
    bridge = BrowserBridge(executor=executor, pipe_name=pipe_name)
    bridge.start()

    try:
        client = NamedPipeClient(pipe_name=pipe_name)

        # 1. Relay a ping through native_host stdio framing -> real Windows Named Pipe -> stdio
        ping_bytes = json.dumps({"type": "ping"}).encode("utf-8")
        stdin_buf = io.BytesIO(struct.pack("<I", len(ping_bytes)) + ping_bytes)
        stdout_buf = io.BytesIO()

        assert relay_once(stdin_buf, stdout_buf, client) is True
        stdout_buf.seek(0)
        pong = read_native_message(stdout_buf)
        assert pong is not None
        assert pong["ok"] is True
        assert pong["pong"] is True
        assert pong["halted"] is False

        # 2. Extension STOP button sends kill_switch over pipe -> engages Spacewalk KillSwitch
        stop_bytes = json.dumps(
            {"type": "kill_switch", "reason": "extension_stop_button"}
        ).encode("utf-8")
        stdin_stop = io.BytesIO(struct.pack("<I", len(stop_bytes)) + stop_bytes)
        stdout_stop = io.BytesIO()

        assert relay_once(stdin_stop, stdout_stop, client) is True
        stdout_stop.seek(0)
        stop_resp = read_native_message(stdout_stop)
        assert stop_resp is not None and stop_resp["halted"] is True
        assert executor.kill_switch.is_triggered is True
        assert executor.kill_switch.reason == "extension_stop_button"

        # 3. Chrome 1 MB host -> extension size limit is enforced
        oversized = {"data": "x" * (MAX_HOST_TO_EXT_BYTES + 10)}
        with pytest.raises(ValueError, match="1 MB"):
            write_native_message(io.BytesIO(), oversized)
    finally:
        bridge.stop()


def test_extension_typescript_dist_artifacts_present() -> None:
    ext_root = Path(__file__).resolve().parent.parent / "extension"
    assert (ext_root / "manifest.json").exists()
    assert (ext_root / "BROWSER_LIMITATIONS.md").exists()
    assert (ext_root / "dist" / "background" / "service_worker.js").exists()
    assert (ext_root / "dist" / "background" / "debugger.js").exists()
    assert (ext_root / "dist" / "content" / "content_script.js").exists()
    assert (ext_root / "dist" / "popup" / "popup.js").exists()


def test_bidirectional_extension_command_dispatch_over_named_pipe(tmp_path: Path) -> None:
    import threading

    from spacewalk.policy.models import ToolCallRequest

    cfg = SpacewalkConfig(audit_log_path=tmp_path / "m4_bidi.jsonl")
    executor = GuardedExecutor(config=cfg, audit_logger=AuditLogger(cfg.audit_log_path))
    pipe_name = default_pipe_name(suffix=f"bidi-{uuid.uuid4().hex[:8]}")

    bridge = BrowserBridge(executor=executor, pipe_name=pipe_name, poll_timeout_sec=2.0, command_timeout_sec=5.0)
    bridge.register_browser_tools()
    bridge.start()

    stop_sim = threading.Event()

    def _simulated_brave_extension() -> None:
        client = NamedPipeClient(pipe_name=pipe_name)
        while not stop_sim.is_set():
            resp = client.request({"type": "poll_command", "timeout_sec": 0.2})
            cmd = resp.get("command")
            if cmd is not None:
                client.request(
                    {
                        "type": "command_result",
                        "id": cmd["id"],
                        "ok": True,
                        "result": {
                            "played_index": cmd["args"]["index"],
                            "title": "Mock 3rd YouTube Video",
                        },
                    }
                )
                break

    t = threading.Thread(target=_simulated_brave_extension, daemon=True)
    t.start()
    try:
        # Wait briefly for poller to register extension_connected=True
        import time

        for _ in range(30):
            if bridge.extension_connected:
                break
            time.sleep(0.05)
        assert bridge.extension_connected is True

        res = executor.execute(
            ToolCallRequest(
                action_id="yt-play-3",
                tool_name="youtube_play_video",
                arguments={"index": 3},
            )
        )
        assert res.executed is True
        assert res.output["played_index"] == 3
        assert res.output["title"] == "Mock 3rd YouTube Video"
    finally:
        stop_sim.set()
        t.join(timeout=2.0)
        bridge.stop()
