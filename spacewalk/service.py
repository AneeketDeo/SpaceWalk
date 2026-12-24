"""Spacewalk live desktop service: Full-duplex Gemini 4 Live + Ollama fallback + UIA + Overlay UI."""

from __future__ import annotations

import argparse
import asyncio
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

from PySide6.QtWidgets import QApplication

from spacewalk.agent.loop import TaskState
from spacewalk.agent.self_healing import SelfHealingEngine
from spacewalk.browser.bridge import BrowserBridge
from spacewalk.config import SpacewalkConfig
from spacewalk.desktop.display import (
    annotate_frame_for_vision,
    capture_monitor_screenshot,
    enable_per_monitor_dpi_awareness,
    list_monitors,
)
from spacewalk.desktop.uia import DesktopTools, register_desktop_tools
from spacewalk.logging_setup import (
    install_asyncio_exception_handler,
    read_recent_runtime_logs,
    setup_runtime_logging,
)
from spacewalk.memory.manager import MemoryManager
from spacewalk.models.gemini_live import GeminiLiveSession, LiveSessionSettings
from spacewalk.models.ollama_client import OllamaFallbackClient, OllamaSettings
from spacewalk.models.router import ModelRouter
from spacewalk.policy.audit import AuditLogger
from spacewalk.policy.executor import GuardedExecutor
from spacewalk.policy.kill_switch import KillSwitch
from spacewalk.secrets import CredentialStore
from spacewalk.ui.overlay import SpacewalkOverlay
from spacewalk.voice.audio import VoiceController
from spacewalk.voice.hotkey import GlobalDoubleTapCtrlListener


class _AsyncRuntime:
    """Runs an asyncio event loop on a dedicated background daemon thread."""

    def __init__(self) -> None:
        self.loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._run, name="spacewalk-asyncio", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        asyncio.set_event_loop(self.loop)
        install_asyncio_exception_handler(self.loop)
        self.loop.run_forever()

    def submit(self, coro: Any):
        return asyncio.run_coroutine_threadsafe(coro, self.loop)

    def stop(self) -> None:
        if self.loop.is_running():
            self.loop.call_soon_threadsafe(self.loop.stop)
        self._thread.join(timeout=2.0)


def run_service(*, dry_run: bool = False, enable_fallback: bool = True) -> None:
    runtime_log_path = Path("audit/spacewalk_runtime.log")
    logger = setup_runtime_logging(runtime_log_path)
    logger.info("Starting Spacewalk service (dry_run=%s, enable_fallback=%s)", dry_run, enable_fallback)
    cred_store_name = "macOS Keychain" if sys.platform == "darwin" else "Windows Credential Manager"

    enable_per_monitor_dpi_awareness()
    config = SpacewalkConfig(
        audit_log_path=Path("audit/spacewalk_service.jsonl"),
        dry_run=dry_run,
    )
    audit = AuditLogger(config.audit_log_path)
    memory = MemoryManager(db_path=Path("data/spacewalk_memory.db"))
    memory.prune_expired_short_term()
    self_healing = SelfHealingEngine(
        memory=memory,
        max_consecutive_failures=config.max_consecutive_failures,
    )
    credentials = CredentialStore()
    runtime = _AsyncRuntime()

    app = QApplication.instance() or QApplication(sys.argv)

    overlay: SpacewalkOverlay | None = None
    voice: VoiceController | None = None
    primary: GeminiLiveSession | None = None
    router: ModelRouter | None = None
    voice_enabled_flag = [False]
    bg_tasks: list[asyncio.Task[Any]] = []
    mic_queue: asyncio.Queue[bytes] = asyncio.Queue(maxsize=120)
    task_state = TaskState(goal="Interactive desktop session", status="running")

    def _on_kill_switch(reason: str) -> None:
        audit.log("kill_switch_triggered", reason=reason)
        voice_enabled_flag[0] = False
        executor.hands_free_voice_confirm = False
        if voice is not None:
            voice.set_enabled(False)
        if primary is not None:
            primary.set_voice_enabled(False)
            runtime.submit(primary.stop_duplex_loop())
        if overlay is not None:
            overlay.notify_voice_state(False)
            overlay.notify_kill_switch(reason)

    kill_switch = KillSwitch(
        hotkey=config.kill_switch_hotkey,
        on_trigger=_on_kill_switch,
    )

    executor = GuardedExecutor(
        config=config,
        kill_switch=kill_switch,
        audit_logger=audit,
    )
    bridge = BrowserBridge(executor=executor)
    bridge.register_browser_tools()
    bridge.start()

    desktop = DesktopTools(config=config)
    register_desktop_tools(executor, desktop)

    # Register real screenshot, wait, and guarded PowerShell execution
    def _screenshot_handler(args: dict[str, Any]) -> dict[str, Any]:
        img, mon = capture_monitor_screenshot(
            monitor_index=args.get("monitor_index"),
            config=config,
            active_app_name="desktop",
        )
        if primary is not None and primary.is_connected:
            # Schedule frame send slightly after tool response completes (avoids WS 1008)
            async def _delayed_send():
                await asyncio.sleep(0.15)
                await primary.send_screen_frame(img, app_name="desktop")

            runtime.submit(_delayed_send())
        return {
            "captured": True,
            "monitor": mon.device_name,
            "width": img.size[0],
            "height": img.size[1],
            "dpi": mon.dpi_x,
        }

    def _wait_handler(args: dict[str, Any]) -> dict[str, Any]:
        secs = min(30.0, max(0.1, float(args.get("seconds", 1.0))))
        time.sleep(secs)
        return {"waited_seconds": secs}

    def _shell_handler(args: dict[str, Any]) -> dict[str, Any]:
        cmd = str(args["command"])
        shell_argv = (
            ["powershell", "-NoProfile", "-Command", cmd]
            if sys.platform == "win32"
            else ["/bin/zsh", "-c", cmd]
        )
        proc = subprocess.run(
            shell_argv,
            cwd=args.get("working_dir") or None,
            capture_output=True,
            text=True,
            timeout=30,
        )
        return {
            "returncode": proc.returncode,
            "stdout": (proc.stdout or "")[:4000],
            "stderr": (proc.stderr or "")[:2000],
        }

    def _send_message_handler(args: dict[str, Any]) -> dict[str, Any]:
        """Paste and send an approved message into the focused/target desktop chat window."""
        target_desc = str(args.get("target_description", ""))
        payload = str(args.get("payload_summary", "")).strip()
        if not payload:
            raise ValueError("payload_summary cannot be empty when sending a message.")

        # If target_description names an open app (e.g. WhatsApp), focus it first
        target_lower = target_desc.lower()
        for win in desktop.list_windows():
            if not win.is_private and not win.is_elevated:
                title_l = win.title.lower()
                app_l = win.app_name.lower()
                if ("whatsapp" in target_lower and ("whatsapp" in title_l or "whatsapp" in app_l)):
                    desktop.focus_window(win.window_handle)
                    break

        # Copy payload to OS clipboard and paste + press Enter
        if sys.platform == "darwin":
            subprocess.run(["pbcopy"], input=payload, text=True, timeout=5, check=True)
            time.sleep(0.1)
            desktop.press_hotkey(["cmd", "v"])
        else:
            subprocess.run(
                ["powershell", "-NoProfile", "-Command", "Set-Clipboard -Value $input"],
                input=payload,
                text=True,
                timeout=5,
                check=True,
            )
            time.sleep(0.1)
            desktop.press_hotkey(["ctrl", "v"])
        time.sleep(0.1)
        desktop.press_hotkey(["enter"])
        return {"sent": True, "target": target_desc, "length": len(payload)}

    executor.register_handler("screenshot", _screenshot_handler)
    executor.register_handler("wait", _wait_handler)
    executor.register_handler("run_shell", _shell_handler)
    executor.register_handler("send_message", _send_message_handler)
    executor.register_handler(
        "mute_voice",
        lambda args: (
            _set_voice_enabled(False)
            or {"muted": True, "reason": str(args.get("reason", "user_watching_media"))}
        ),
    )
    executor.register_handler(
        "recall_memory",
        lambda args: {
            "matches": [
                m.model_dump()
                for m in memory.recall(
                    str(args["query"]),
                    tool_name=str(args.get("tool_name", "")),
                    limit=int(args.get("limit", 5)),
                )
            ],
            "stats": memory.stats(),
        },
    )
    executor.register_handler(
        "save_learned_fix",
        lambda args: {
            "saved": True,
            "entry": self_healing.record_user_fix(
                problem=str(args["problem"]),
                fix_instruction=str(args["fix_instruction"]),
                tool_name=str(args.get("tool_name", "")),
                tags=list(args.get("tags") or ["user_fix"]),
            ).model_dump(),
        },
    )
    executor.register_handler(
        "get_recent_logs",
        lambda args: {
            "log_path": str(runtime_log_path),
            "lines": read_recent_runtime_logs(
                runtime_log_path, max_lines=int(args.get("max_lines", 30))
            ),
        },
    )

    def _enqueue_mic_chunk(pcm_bytes: bytes) -> None:
        def _put() -> None:
            if mic_queue.full():
                try:
                    mic_queue.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            mic_queue.put_nowait(pcm_bytes)

        if runtime.loop.is_running():
            runtime.loop.call_soon_threadsafe(_put)

    def _set_voice_enabled(enabled: bool) -> None:
        if enabled == voice_enabled_flag[0]:
            return
        voice_enabled_flag[0] = enabled
        # Hands-free voice confirmation automatically active while talking!
        executor.hands_free_voice_confirm = enabled
        audit.log("voice_toggled", enabled=enabled, trigger="double_ctrl_or_ui")
        if voice is not None:
            voice.set_enabled(enabled)
        if primary is not None:
            primary.set_voice_enabled(enabled)
            if enabled and credentials.has_gemini_api_key() and not primary.is_connected:
                runtime.submit(_connect_duplex())
        if overlay is not None:
            overlay.notify_voice_state(enabled)
            if enabled and not credentials.has_gemini_api_key():
                overlay.append_log_safe(
                    "[VOICE] Click ⚙ Settings -> Set API Key to connect gemini-4-live."
                )

    def _toggle_voice() -> None:
        if not kill_switch.is_triggered:
            _set_voice_enabled(not voice_enabled_flag[0])

    # 100% standalone native Windows duplex audio (zero browser dependency!)
    voice = VoiceController(on_mic_chunk=_enqueue_mic_chunk)

    primary = GeminiLiveSession(
        executor=executor,
        config=config,
        settings=LiveSessionSettings(speaker_muted=True),
        credential_store=credentials,
        on_transcript_chunk=lambda chunk: overlay.append_transcript_safe(chunk) if overlay else None,
        on_input_transcript_chunk=lambda chunk: overlay.append_log_safe(f"You (voice): {chunk}") if overlay else None,
        on_audio_output=lambda pcm: voice.play_pcm(pcm) if voice else None,
        on_interrupted=lambda: voice.clear_playback_buffer() if voice else None,
        on_activity_change=lambda mode, detail: overlay.set_activity_safe(mode, detail) if overlay else None,
        self_healing=self_healing,
    )
    fallback: OllamaFallbackClient | None = (
        OllamaFallbackClient(
            executor=executor,
            config=config,
            settings=OllamaSettings(model="qwen3-vl:8b"),
        )
        if enable_fallback
        else None
    )
    router = ModelRouter(
        primary=primary,
        fallback=fallback,
        on_model_change=lambda m: overlay.set_active_model_safe(m) if overlay else None,
    )

    async def _send_fresh_screen_frame() -> None:
        if primary is None or not primary.is_connected or kill_switch.is_triggered:
            return
        try:
            img, mon = capture_monitor_screenshot(config=config, active_app_name="desktop")
            annotated = annotate_frame_for_vision(img, mon)
            await primary.send_screen_frame(annotated, app_name="desktop")
        except Exception:
            pass

    async def _audio_send_loop() -> None:
        """Drain 40ms native mic chunks directly -> gemini-4-live (no browser needed)."""
        while not kill_switch.is_triggered:
            try:
                chunk = await asyncio.wait_for(mic_queue.get(), timeout=0.25)
            except asyncio.TimeoutError:
                continue
            if not voice_enabled_flag[0] or primary is None or not primary.is_connected:
                continue
            try:
                await primary.send_audio_chunk(chunk)
            except Exception:
                pass

    async def _periodic_screen_vision_loop() -> None:
        """Send a fresh redacted screen frame every 3s while voice is active (<= 0.33 FPS)."""
        while not kill_switch.is_triggered:
            await asyncio.sleep(3.0)
            if voice_enabled_flag[0] and primary is not None and primary.is_connected:
                await _send_fresh_screen_frame()

    async def _connect_duplex() -> None:
        if overlay is None or primary is None:
            return
        try:
            overlay.set_status_safe("Connecting gemini-4-live...")
            await primary.start_duplex_loop()
            await _send_fresh_screen_frame()
            if not bg_tasks:
                bg_tasks.append(asyncio.create_task(_audio_send_loop()))
                bg_tasks.append(asyncio.create_task(_periodic_screen_vision_loop()))
            overlay.set_active_model_safe(primary.active_model_id)
            overlay.set_status_safe("Connected (Standalone Voice Ready)")
            overlay.append_log_safe(
                "[LIVE] Connected to gemini-4-live! Standalone voice + hands-free voice approval ready (2x Ctrl)."
            )
        except Exception as exc:
            overlay.set_status_safe("Fallback / Offline")
            overlay.append_log_safe(f"[LIVE] Could not connect to gemini-4-live: {exc}")

    async def _handle_chat_async(user_text: str) -> None:
        if overlay is None or primary is None or router is None:
            return
        try:
            overlay.set_status_safe("Thinking...")
            # If full-duplex Live session is active, attach a fresh screen frame and send directly
            if primary.is_connected and not router.is_on_fallback:
                await _send_fresh_screen_frame()
                await primary.send_text_message(user_text)
                overlay.set_spend_safe(primary.spend.totals.session_spend_usd)
                overlay.set_status_safe("Connected (Full-Duplex Ready)")
                return

            # Otherwise route via ModelRouter (tries Gemini if key exists, else Ollama fallback)
            if credentials.has_gemini_api_key():
                await _connect_duplex()
                if primary.is_connected:
                    await primary.send_text_message(user_text)
                    overlay.set_spend_safe(primary.spend.totals.session_spend_usd)
                    overlay.set_status_safe("Connected (Full-Duplex Ready)")
                    return

            # Fallback to local Ollama if enabled and reachable
            if fallback is not None and fallback.is_available():
                overlay.set_active_model_safe(fallback.active_model_id)
                res, pause = await asyncio.to_thread(
                    fallback.send_text_turn, user_text, handover_state=task_state
                )
                if res.transcript:
                    overlay.append_transcript_safe(res.transcript)
                if pause:
                    overlay.set_status_safe("Paused (Capability Missing)")
                else:
                    overlay.set_status_safe("Ready (Ollama)")
                return

            overlay.set_status_safe("Setup Needed")
            if fallback is None:
                overlay.append_log_safe(
                    "[SETUP] No Gemini API key stored (and Ollama fallback is disabled). "
                    "Click 'Set API Key' above for gemini-4-live (chat + full-duplex voice)."
                )
            else:
                overlay.append_log_safe(
                    "[SETUP] No Gemini API key stored and Ollama is not running. "
                    "Click 'Set API Key' above for gemini-4-live (chat + full-duplex voice), "
                    "or start Ollama & run 'ollama pull qwen3-vl:8b' for local fallback."
                )
        except Exception as exc:
            overlay.set_status_safe("Error")
            overlay.append_log_safe(f"[ERROR] {exc}")

    def _on_user_submit(text: str) -> None:
        if kill_switch.is_triggered:
            if overlay:
                overlay.append_log("Spacewalk is halted by Kill Switch.")
            return
        runtime.submit(_handle_chat_async(text))

    def _on_api_key_updated(new_key: str) -> None:
        credentials.set_gemini_api_key(new_key)
        # Reset cached client so it picks up the newly stored key
        if primary is not None:
            primary._client = None
        if overlay is not None:
            overlay.append_log(f"[KEY] Saved Gemini API key in {cred_store_name}. Connecting...")
        runtime.submit(_connect_duplex())

    double_ctrl = GlobalDoubleTapCtrlListener(
        on_double_tap=_toggle_voice,
    )

    def _on_enroll_voice() -> None:
        if overlay is None or voice is None:
            return
        overlay.append_log_safe("[VOICE] Enrolling your voice — speak naturally for 3 seconds...")
        overlay.set_status_safe("Enrolling voice (3s)...")

        def _worker() -> None:
            was_enabled = voice.enabled
            if was_enabled:
                voice.set_enabled(False)
            try:
                voice.enroll_user_voice(duration_sec=3.0)
                overlay.only_my_voice_checkbox.setChecked(True)
                overlay.append_log_safe(
                    "[VOICE] Voice print saved locally! Spacewalk will now ignore background noise & other voices."
                )
                overlay.set_status_safe("Voice Enrolled")
            except Exception as exc:
                overlay.append_log_safe(f"[VOICE] Enrollment failed: {exc}")
                overlay.set_status_safe("Ready")
            finally:
                if was_enabled:
                    voice.set_enabled(True)

        threading.Thread(target=_worker, name="spacewalk-voice-enroll", daemon=True).start()

    initial_model = "gemini-4-live" if credentials.has_gemini_api_key() else "Setup Needed"
    overlay = SpacewalkOverlay(
        kill_switch=kill_switch,
        active_model=initial_model,
        spend_cap_usd=config.spending_cap_session_usd,
        max_steps=config.max_steps_per_task,
        dry_run=config.dry_run,
        only_my_voice=voice.voice_gate.only_my_voice,
        on_submit=_on_user_submit,
    )
    executor.confirm_callback = overlay.request_confirmation_threadsafe
    overlay.voice_toggled.connect(_set_voice_enabled)
    overlay.only_my_voice_toggled.connect(
        lambda val: setattr(voice.voice_gate, "only_my_voice", val)
    )
    overlay.enroll_voice_requested.connect(_on_enroll_voice)
    overlay.resume_requested.connect(lambda: runtime.submit(_connect_duplex()))
    overlay.dry_run_toggled.connect(lambda val: setattr(config, "dry_run", val))
    overlay.step_limit_changed.connect(lambda val: setattr(config, "max_steps_per_task", int(val)))

    def _on_spend_cap_changed(val: float) -> None:
        config.spending_cap_session_usd = float(val)
        if primary is not None:
            primary.spend.session_cap_usd = float(val)
            overlay.set_spend(primary.spend.totals.session_spend_usd)

    def _on_reset_session() -> None:
        executor.steps_taken = 0
        executor.session_spend_usd = 0.0
        if primary is not None:
            primary.spend.totals.session_spend_usd = 0.0
            primary._consecutive_tool_failures = 0
        overlay.set_spend(0.0)
        overlay.append_log("[SESSION] Step and spend counters reset to 0.")

    overlay.spend_cap_changed.connect(_on_spend_cap_changed)
    overlay.reset_session_requested.connect(_on_reset_session)
    overlay.api_key_updated.connect(_on_api_key_updated)

    # Periodic HUD ambient noise & energy telemetry updater
    from PySide6.QtCore import QTimer

    telemetry_timer = QTimer(overlay)

    def _update_telemetry() -> None:
        overlay.hud.set_telemetry(
            ambient_db=voice.voice_gate.ambient_db,
            energy=min(1.0, voice.voice_gate.last_rms * 8.0),
        )
        ext_state = "Brave Ext: CONNECTED" if bridge.extension_connected else "Brave Ext: Waiting (reload in brave://extensions)"
        if primary is not None and primary.is_connected:
            overlay.set_status(f"Live | {ext_state}")

    telemetry_timer.timeout.connect(_update_telemetry)
    telemetry_timer.start(500)

    ks_ok = kill_switch.start_hotkey_listener()
    dc_ok = double_ctrl.start()
    monitors = list_monitors()

    overlay.append_log("=== Spacewalk Live Service (Full-Duplex Voice + Screen Control) ===")
    overlay.append_log(f"• Named Pipe (user-only): {bridge.server.pipe_name}")
    overlay.append_log(f"• Displays: {len(monitors)} (Per-Monitor V2 DPI) | UIA + Screenshot + Shell tools ready")
    overlay.append_log(f"• Global Kill Switch ({config.kill_switch_hotkey}): {'ACTIVE' if ks_ok else 'UI-only'}")
    overlay.append_log(f"• Double-Tap Ctrl Voice Toggle: {'ACTIVE' if dc_ok else 'UI-only'}")

    if credentials.has_gemini_api_key():
        runtime.submit(_connect_duplex())
    elif fallback is not None and fallback.is_available():
        overlay.set_active_model(fallback.active_model_id)
        overlay.set_status("Ready (Ollama Local)")
        overlay.append_log("• Connected to local Ollama. Click 'Set API Key' for gemini-4-live full-duplex voice.")
    else:
        overlay.set_status("Click 'Set API Key' to connect")
        overlay.append_log(
            f"• Click 'Set API Key' above to enter your Gemini API key (saved in {cred_store_name}) "
            "and unlock free-form chat, screen control, and full-duplex voice!"
        )

    # Allow Ctrl+C in terminal to cleanly quit the Qt event loop
    signal.signal(signal.SIGINT, lambda *_args: app.quit())

    overlay.show()
    print(
        f"Spacewalk Service started | pipe={bridge.server.pipe_name} | kill_switch={ks_ok} | double_ctrl={dc_ok} | has_key={credentials.has_gemini_api_key()}",
        flush=True,
    )

    try:
        app.exec()
    finally:
        double_ctrl.stop()
        kill_switch.stop_hotkey_listener()
        voice.close()

        async def _shutdown_async() -> None:
            for t in bg_tasks:
                t.cancel()
            if bg_tasks:
                await asyncio.gather(*bg_tasks, return_exceptions=True)
            if primary is not None:
                await primary.close()

        try:
            runtime.submit(_shutdown_async()).result(timeout=3.0)
        except Exception:
            pass
        runtime.stop()
        bridge.stop()


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Spacewalk live full-duplex desktop service")
    parser.add_argument("--dry-run", action="store_true", help="Start with Dry-Run enabled")
    parser.add_argument(
        "--no-fallback",
        action="store_true",
        help="Disable local Ollama fallback completely (use Gemini Live only)",
    )
    args = parser.parse_args()
    run_service(dry_run=args.dry_run, enable_fallback=not args.no_fallback)


if __name__ == "__main__":
    main()
