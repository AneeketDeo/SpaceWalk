"""Live end-to-end evaluation against gemini-4-live (vision frame + tool call + audio output + transcription)."""

from __future__ import annotations

import asyncio
import json
import tempfile
import time
from pathlib import Path

from spacewalk.config import SpacewalkConfig
from spacewalk.desktop.display import capture_monitor_screenshot
from spacewalk.desktop.uia import DesktopTools, _parse_visual_point, register_desktop_tools
from spacewalk.models.gemini_live import GeminiLiveSession, LiveSessionSettings
from spacewalk.policy.audit import AuditLogger
from spacewalk.policy.executor import GuardedExecutor


async def run_live_eval() -> None:
    t0 = time.perf_counter()
    assert _parse_visual_point(json.dumps({"point": [142, 618]})) == (142, 618)

    with tempfile.TemporaryDirectory() as tmp:
        cfg = SpacewalkConfig(audit_log_path=Path(tmp) / "live_eval.jsonl")
        ex = GuardedExecutor(config=cfg, audit_logger=AuditLogger(cfg.audit_log_path))
        register_desktop_tools(ex, DesktopTools(config=cfg))

        audio_bytes = [0]
        live = GeminiLiveSession(
            executor=ex,
            config=cfg,
            settings=LiveSessionSettings(speaker_muted=False),
            on_audio_output=lambda b: audio_bytes.__setitem__(0, audio_bytes[0] + len(b)),
        )
        await live.connect()
        try:
            img, mon = capture_monitor_screenshot(config=cfg, active_app_name="desktop")
            frame_ok = await live.send_screen_frame(img, app_name="desktop")
            res = await live.send_text_turn(
                "Say hello in 5 words, confirm you can see my screen, and call desktop_list_windows."
            )
            elapsed = time.perf_counter() - t0
            print("=== Spacewalk LIVE gemini-4-live Eval ===")
            print(f"Elapsed:       {elapsed:.2f}s")
            print(f"Screen frame:  sent={frame_ok} ({img.size[0]}x{img.size[1]} on {mon.device_name})")
            print(f"Audio output:  {audio_bytes[0]} bytes (24 kHz PCM)")
            print(f"Tool calls:    {[(r.tool_name, r.executed, r.error) for r in res.tool_results]}")
            print(f"Transcript:    {res.transcript}")
            print(f"Spend:         ${res.session_spend_usd:.6f}")
            assert frame_ok is True
            assert audio_bytes[0] > 0, "Expected live audio output bytes from gemini-4-live"
            assert any(r.tool_name == "desktop_list_windows" and r.executed for r in res.tool_results)
        finally:
            await live.close()


if __name__ == "__main__":
    asyncio.run(run_live_eval())
