"""Milestone 7 tests: double-tap Ctrl voice toggle, chord filtering, VoiceController, and Live audio gating."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import pytest

from spacewalk.config import SpacewalkConfig
from spacewalk.models.gemini_live import GeminiLiveSession
from spacewalk.policy.audit import AuditLogger
from spacewalk.policy.executor import GuardedExecutor
from spacewalk.voice.audio import VoiceController
from spacewalk.voice.hotkey import DoubleTapCtrlDetector
from spacewalk.voice.speaker_gate import SpeakerVoiceGate


def _make_sine_pcm16(freq_hz: float, amplitude: float = 0.4, duration_sec: float = 0.1) -> bytes:
    import math
    import struct

    sr = 16_000
    n = int(sr * duration_sec)
    samples = [int(max(-1.0, min(1.0, amplitude * math.sin(2.0 * math.pi * freq_hz * i / sr))) * 32767) for i in range(n)]
    return struct.pack(f"<{n}h", *samples)


def test_speaker_voice_gate_filters_noise_and_matches_enrolled_voice(tmp_path: Path) -> None:
    gate = SpeakerVoiceGate(profile_path=tmp_path / "voice_profile.json")

    # Quiet room noise is rejected
    quiet_noise = _make_sine_pcm16(180.0, amplitude=0.002)
    assert gate.should_forward_chunk(quiet_noise, assistant_speaking=False) is False

    # Enroll user voice around 220 Hz fundamental
    owner_chunks = [_make_sine_pcm16(220.0, amplitude=0.35) for _ in range(5)]
    profile = gate.enroll_from_chunks(owner_chunks)
    assert len(profile.feature_vector) == 8
    assert gate.only_my_voice is True

    # Enrolled voice passes
    assert gate.should_forward_chunk(_make_sine_pcm16(220.0, amplitude=0.35), assistant_speaking=False) is True

    # Very different spectral signature (high-pitched noise/other voice at 2600 Hz) is rejected
    assert gate.should_forward_chunk(_make_sine_pcm16(2600.0, amplitude=0.35), assistant_speaking=False) is False


def test_double_tap_ctrl_triggers_on_two_clean_taps_and_ignores_chords() -> None:
    det = DoubleTapCtrlDetector(window_sec=0.45, max_tap_hold_sec=0.30, cooldown_sec=0.35)

    # Tap 1: press at 1.00, release at 1.08
    assert det.update(ctrl_pressed=True, other_key_pressed=False, now=1.00) is False
    assert det.update(ctrl_pressed=False, other_key_pressed=False, now=1.08) is False

    # Tap 2 within window: press at 1.20, release at 1.28 -> TRIGGERS
    assert det.update(ctrl_pressed=True, other_key_pressed=False, now=1.20) is False
    assert det.update(ctrl_pressed=False, other_key_pressed=False, now=1.28) is True

    # Ctrl+C chord twice quickly must NOT trigger
    assert det.update(ctrl_pressed=True, other_key_pressed=True, now=2.00) is False
    assert det.update(ctrl_pressed=False, other_key_pressed=False, now=2.08) is False
    assert det.update(ctrl_pressed=True, other_key_pressed=True, now=2.20) is False
    assert det.update(ctrl_pressed=False, other_key_pressed=False, now=2.28) is False

    # Too slow (> 0.45s gap) must NOT trigger
    assert det.update(ctrl_pressed=True, other_key_pressed=False, now=3.00) is False
    assert det.update(ctrl_pressed=False, other_key_pressed=False, now=3.05) is False
    assert det.update(ctrl_pressed=True, other_key_pressed=False, now=3.70) is False
    assert det.update(ctrl_pressed=False, other_key_pressed=False, now=3.75) is False


def test_voice_controller_toggle_and_state_callback() -> None:
    states: list[bool] = []
    vc = VoiceController(on_state_change=states.append)
    assert vc.enabled is False

    assert vc.toggle() is True
    assert vc.enabled is True
    assert vc.toggle() is False
    assert vc.enabled is False
    assert states == [True, False]
    vc.close()


@pytest.mark.asyncio
async def test_gemini_live_audio_chunk_gating(tmp_path: Path) -> None:
    cfg = SpacewalkConfig(audit_log_path=tmp_path / "m7_audio.jsonl")
    executor = GuardedExecutor(config=cfg, audit_logger=AuditLogger(cfg.audit_log_path))
    sent_audio: list[Any] = []

    class _FakeSess:
        async def send_realtime_input(self, **kwargs: Any) -> None:
            if kwargs.get("audio") is not None:
                sent_audio.append(kwargs["audio"])

    @asynccontextmanager
    async def factory(_m: str, _c: Any):
        yield _FakeSess()

    live = GeminiLiveSession(executor=executor, config=cfg, session_factory=factory)
    await live.connect()

    # Muted by default -> audio chunk blocked
    assert await live.send_audio_chunk(b"\x00" * 3200) is False

    # Unmute via double-tap Ctrl -> audio chunk streams
    live.set_voice_enabled(True)
    assert await live.send_audio_chunk(b"\x00" * 3200) is True
    assert len(sent_audio) == 1

    # Pending tool call -> audio chunk blocked (prevents WS 1008)
    live._tool_call_pending = True
    assert await live.send_audio_chunk(b"\x00" * 3200) is False
    live._tool_call_pending = False

    # Kill switch -> audio chunk blocked
    executor.kill_switch.trigger("test_stop")
    assert await live.send_audio_chunk(b"\x00" * 3200) is False

    await live.close()


@pytest.mark.asyncio
async def test_web_audio_bridge_serves_worklet_and_relays_pcm() -> None:
    import asyncio
    import socket
    import urllib.request

    from websockets.asyncio.client import connect as ws_connect

    from spacewalk.voice.web_bridge import WebAudioBridge

    # Pick an ephemeral free localhost port
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]

    toggled = [0]
    bridge = WebAudioBridge(port=port, on_toggle=lambda: toggled.__setitem__(0, toggled[0] + 1))
    await bridge.start()
    try:
        # 1. Verify HTML & AudioWorklet served with strict CSP (in thread so event loop isn't blocked)
        def _fetch_worklet() -> str:
            with urllib.request.urlopen(f"{bridge.url}/mic-worklet.js", timeout=3) as resp:
                return resp.read().decode("utf-8")

        body = await asyncio.to_thread(_fetch_worklet)
        assert "spacewalk-mic" in body

        # 2. Connect WebSocket with valid Origin and verify bidirectional binary PCM + toggle
        async with ws_connect(
            f"ws://127.0.0.1:{port}/ws",
            origin=bridge.url,
        ) as ws:
            # Initial status event
            first = await ws.recv()
            assert "idle" in str(first)

            # Send 16 kHz PCM from browser -> Python mic_queue
            pcm_in = b"\x01\x02" * 640
            await ws.send(pcm_in)
            queued = await bridge.mic_queue.get()
            assert queued == pcm_in

            # Send 24 kHz PCM from Python -> browser speaker
            pcm_out = b"\x03\x04" * 480
            bridge.play(pcm_out)
            received = await ws.recv()
            assert received == pcm_out

            # Toggle command
            await ws.send('{"type":"toggle"}')
            pong = await ws.ping()
            await pong
            assert toggled[0] == 1
    finally:
        await bridge.stop()


def test_hands_free_voice_confirmation_flow_and_hard_blocks(tmp_path: Path) -> None:
    from spacewalk.policy.models import ToolCallRequest

    cfg = SpacewalkConfig(audit_log_path=tmp_path / "m7_voice_confirm.jsonl")
    ex = GuardedExecutor(
        config=cfg,
        audit_logger=AuditLogger(cfg.audit_log_path),
        hands_free_voice_confirm=True,
    )
    ran: list[str] = []
    ex.register_handler("run_shell", lambda args: ran.append(args["command"]) or {"stdout": "ok"})

    # 1. Confirm-gated command queues cleanly for spoken confirmation (no blocking modal!)
    res1 = ex.execute(
        ToolCallRequest(
            action_id="hf-1",
            tool_name="run_shell",
            arguments={"command": "Get-Date"},
        )
    )
    assert res1.executed is False
    assert res1.output["status"] == "confirmation_required"
    assert res1.output["action_id"] == "hf-1"
    assert ran == []

    # 2. User says "yes" -> model calls confirm_pending_action("hf-1") -> executes immediately!
    res2 = ex.execute(
        ToolCallRequest(
            action_id="hf-confirm-1",
            tool_name="confirm_pending_action",
            arguments={"action_id": "hf-1"},
        )
    )
    assert res2.executed is True
    assert res2.output["status"] == "executed"
    assert ran == ["Get-Date"]

    # 3. Cancel flow: user says "no" -> cancel_pending_action never executes it
    res3 = ex.execute(
        ToolCallRequest(
            action_id="hf-2",
            tool_name="run_shell",
            arguments={"command": "Get-Location"},
        )
    )
    assert res3.output["status"] == "confirmation_required"
    res4 = ex.execute(
        ToolCallRequest(
            action_id="hf-cancel-2",
            tool_name="cancel_pending_action",
            arguments={"action_id": "hf-2"},
        )
    )
    assert res4.executed is True
    assert res4.output["status"] == "cancelled"
    assert ran == ["Get-Date"]

    # 4. Hard-blocked actions (e.g., disabling Defender) are STILL denied and never queued!
    res_bad = ex.execute(
        ToolCallRequest(
            action_id="hf-bad",
            tool_name="run_shell",
            arguments={"command": "Set-MpPreference -DisableRealtimeMonitoring $true"},
        )
    )
    assert res_bad.executed is False
    assert res_bad.decision.rule_id == "BLOCKED_SECURITY_TAMPERING"
    assert "hf-bad" not in ex.pending_actions
