"""Runnable Milestone 4 demo: User-restricted Named Pipe + Native Host stdio relay + MV3 Extension check."""

from __future__ import annotations

import io
import json
import struct
import tempfile
import uuid
from pathlib import Path

from native_host.host import read_native_message, relay_once
from native_host.install_host import write_host_files
from spacewalk.browser.bridge import BROWSER_TOOLS, BrowserBridge
from spacewalk.config import SpacewalkConfig
from spacewalk.ipc.named_pipe import NamedPipeClient, default_pipe_name
from spacewalk.policy.audit import AuditLogger
from spacewalk.policy.executor import GuardedExecutor


def run_demo() -> None:
    print("=== Spacewalk Milestone 4 Demo (Extension + Native Messaging + Named Pipe) ===")
    audit_path = Path("audit/milestone4_demo.jsonl")
    if audit_path.exists():
        audit_path.unlink()

    cfg = SpacewalkConfig(audit_log_path=audit_path)
    executor = GuardedExecutor(config=cfg, audit_logger=AuditLogger(audit_path))
    pipe_name = default_pipe_name(suffix=f"demo-{uuid.uuid4().hex[:8]}")

    bridge = BrowserBridge(executor=executor, pipe_name=pipe_name)
    bridge.register_browser_tools()
    bridge.start()

    try:
        print(f"[1] Named Pipe started: {bridge.server.pipe_name}")
        print(f"[1b] Pipe SDDL (current user only): {bridge.server.sddl}")
        print(f"[1c] Registered {len(BROWSER_TOOLS)} browser tools on GuardedExecutor")

        # 2. Relay ping through native_host stdio framing -> Named Pipe
        client = NamedPipeClient(pipe_name=pipe_name)
        req_bytes = json.dumps({"type": "ping"}).encode("utf-8")
        out_buf = io.BytesIO()
        relay_once(io.BytesIO(struct.pack("<I", len(req_bytes)) + req_bytes), out_buf, client)
        out_buf.seek(0)
        pong = read_native_message(out_buf)
        print(f"[2] Native Host -> Named Pipe ping response: {pong}")

        # 3. Relay Extension Stop button -> Spacewalk KillSwitch
        stop_bytes = json.dumps({"type": "kill_switch", "reason": "extension_stop_button"}).encode("utf-8")
        out_stop = io.BytesIO()
        relay_once(io.BytesIO(struct.pack("<I", len(stop_bytes)) + stop_bytes), out_stop, client)
        print(f"[3] Extension STOP propagated to KillSwitch: triggered={executor.kill_switch.is_triggered} ({executor.kill_switch.reason})")

        # 4. Dry-run Native Messaging manifest generation with strict extension ID allowlist
        with tempfile.TemporaryDirectory() as tmp:
            manifest_path, launcher_path = write_host_files(
                output_dir=Path(tmp),
                extension_ids=["abcdefghijklmnopabcdefghijklmnop"],
            )
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            print(f"[4] Native manifest allowlist: {manifest['allowed_origins']} (launcher={launcher_path.name})")

        # 5. Verify compiled MV3 extension files
        ext_dist = Path("extension/dist")
        built = sorted(str(p.relative_to("extension")) for p in ext_dist.rglob("*.js")) if ext_dist.exists() else []
        print(f"[5] Built MV3 TypeScript extension bundles: {built}")
    finally:
        bridge.stop()


if __name__ == "__main__":
    run_demo()
