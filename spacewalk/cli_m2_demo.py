"""Runnable Milestone 2 demo: Gemini 4 Live text session with mock tools."""

from __future__ import annotations

import argparse
import asyncio
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from PIL import Image

from spacewalk.config import SpacewalkConfig
from spacewalk.models.gemini_live import (
    GEMINI_4_LIVE_MODEL,
    GeminiLiveSession,
    LiveSessionSettings,
)
from spacewalk.models.mock_tools import register_mock_tools
from spacewalk.policy.audit import AuditLogger
from spacewalk.policy.executor import GuardedExecutor
from spacewalk.secrets import CredentialStore


class _DemoLiveServer:
    """In-memory mock of Gemini 4 Live WebSocket protocol for offline verification."""

    def __init__(self) -> None:
        self.connection_configs: list[Any] = []
        self.tool_responses_received: list[Any] = []
        self.frames_received: int = 0
        self._turn_index = 0

    @asynccontextmanager
    async def connect(self, model: str, config: Any):
        self.connection_configs.append((model, config))
        yield _DemoAsyncSession(self)


class _DemoAsyncSession:
    def __init__(self, server: _DemoLiveServer) -> None:
        self._server = server
        self._queue: asyncio.Queue[Any] = asyncio.Queue()

    async def send_client_content(self, *, turns: Any = None, turn_complete: bool = True) -> None:
        self._server._turn_index += 1
        idx = self._server._turn_index
        if idx == 1:
            # Turn 1: Issue resumption handle, call list_tabs, emit GoAway, output transcription + muted audio
            await self._queue.put(
                SimpleNamespace(
                    session_resumption_update=SimpleNamespace(new_handle="resume-tok-demo-001"),
                    usage_metadata=SimpleNamespace(prompt_token_count=400, response_token_count=80),
                    tool_call=SimpleNamespace(
                        function_calls=[
                            SimpleNamespace(id="call-tabs-1", name="list_tabs", args={})
                        ]
                    ),
                )
            )
        else:
            # Turn 2 (after GoAway reconnect): try high-risk delete_item, then summarize
            await self._queue.put(
                SimpleNamespace(
                    tool_call=SimpleNamespace(
                        function_calls=[
                            SimpleNamespace(
                                id="call-del-1",
                                name="delete_item",
                                args={"target_description": "mock_report.txt"},
                            )
                        ]
                    ),
                )
            )

    async def send_tool_response(self, *, function_responses: list[Any]) -> None:
        self._server.tool_responses_received.extend(function_responses)
        if self._server._turn_index == 1:
            await self._queue.put(
                SimpleNamespace(
                    go_away=SimpleNamespace(time_left="3s"),
                    server_content=SimpleNamespace(
                        output_transcription=SimpleNamespace(
                            text="Found 2 mock tabs: Mock Docs and Mock Inbox."
                        ),
                        model_turn=SimpleNamespace(
                            parts=[SimpleNamespace(inline_data=SimpleNamespace(data=b"\x00" * 512))]
                        ),
                        turn_complete=True,
                    ),
                )
            )
        else:
            await self._queue.put(
                SimpleNamespace(
                    usage_metadata=SimpleNamespace(prompt_token_count=300, response_token_count=60),
                    server_content=SimpleNamespace(
                        output_transcription=SimpleNamespace(
                            text="Understood: deletion was declined by policy confirmation."
                        ),
                        model_turn=None,
                        turn_complete=True,
                    ),
                )
            )

    async def send_realtime_input(self, **kwargs: Any) -> None:
        if kwargs.get("video") is not None:
            self._server.frames_received += 1

    async def receive(self):
        while True:
            msg = await self._queue.get()
            yield msg
            sc = getattr(msg, "server_content", None)
            if sc is not None and getattr(sc, "turn_complete", False):
                break


async def run_mock_demo() -> None:
    audit_path = Path("audit/milestone2_demo.jsonl")
    if audit_path.exists():
        audit_path.unlink()

    config = SpacewalkConfig(audit_log_path=audit_path, spending_cap_session_usd=1.00)
    executor = GuardedExecutor(
        config=config,
        audit_logger=AuditLogger(audit_path),
        confirm_callback=lambda decision: False,
    )
    register_mock_tools(executor)

    server = _DemoLiveServer()
    session = GeminiLiveSession(
        executor=executor,
        config=config,
        settings=LiveSessionSettings(
            model_id=GEMINI_4_LIVE_MODEL,
            speaker_muted=True,
            reconnect_base_delay_sec=0.0,
        ),
        session_factory=server.connect,
    )

    print("=== Spacewalk Milestone 2 Demo (Gemini 4 Live + Mock Tools) ===")
    try:
        # Turn 1: Text input -> mock tool call -> output transcription (speaker muted) + GoAway
        res1 = await session.send_text_turn("List my open browser tabs.")
        print(f"[1] Active model: {res1.model_id}")
        print(f"[1b] Output transcription: {res1.transcript}")
        print(f"[1c] Speaker muted (discarded audio bytes): {session.audio_bytes_discarded}")
        print(f"[1d] Resumption handle captured: {res1.resumption_handle}")

        # On-demand frame gating (max 1 FPS + private app block)
        img = Image.new("RGB", (128, 72), color=(40, 80, 120))
        f1 = await session.send_screen_frame(img, app_name="msedge.exe", now_monotonic=10.0)
        f2 = await session.send_screen_frame(img, app_name="msedge.exe", now_monotonic=10.3)
        f3 = await session.send_screen_frame(img, app_name="KeePassXC.exe", now_monotonic=12.0)
        print(f"[2] 1 FPS frame gating: first={f1}, too_fast={f2}, private_app={f3} (sent={server.frames_received})")

        # Turn 2: Auto-reconnects on GoAway using resumption handle, high-risk tool confirmation declined
        res2 = await session.send_text_turn("Delete mock_report.txt.")
        print(f"[3] Reconnected after GoAway: reconnect_count={session.reconnect_count}")
        print(f"[3b] Resumed handle sent on reconnect: {server.connection_configs[-1][1].session_resumption.handle}")
        print(f"[3c] Compression enabled: trigger={server.connection_configs[0][1].context_window_compression.trigger_tokens}")
        print(f"[3d] Turn 2 transcription: {res2.transcript}")
        print(f"[3e] Session spend tracked: ${res2.session_spend_usd:.6f}")
    finally:
        await session.close()


async def run_live_demo(prompt: str) -> None:
    store = CredentialStore()
    if not store.has_gemini_api_key():
        print("No Gemini API key found in Windows Credential Manager.")
        print("Run: uv run python -m spacewalk.cli_m2_demo --set-key")
        return

    config = SpacewalkConfig(audit_log_path=Path("audit/milestone2_live.jsonl"))
    executor = GuardedExecutor(
        config=config,
        audit_logger=AuditLogger(config.audit_log_path),
        confirm_callback=lambda decision: input(f"\n[CONFIRM] {decision.confirmation_prompt} [y/N]: ").strip().lower() == "y",
    )
    register_mock_tools(executor)

    session = GeminiLiveSession(
        executor=executor,
        config=config,
        credential_store=store,
        on_transcript_chunk=lambda chunk: print(chunk, end="", flush=True),
    )
    print(f"=== Spacewalk Live Session ({session.active_model_id}, speaker muted) ===")
    try:
        res = await session.send_text_turn(prompt)
        print(f"\n[Done] spend=${res.session_spend_usd:.6f}, handle={res.resumption_handle}")
    finally:
        await session.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Spacewalk Milestone 2 Demo")
    parser.add_argument("--live", action="store_true", help="Connect to real gemini-4-live API")
    parser.add_argument("--prompt", default="List my open browser tabs and summarize them.")
    parser.add_argument("--set-key", action="store_true", help="Store Gemini API key in Windows Credential Manager")
    args = parser.parse_args()

    if args.set_key:
        import getpass

        key = getpass.getpass("Enter Gemini API key (stored in Windows Credential Manager): ")
        CredentialStore().set_gemini_api_key(key)
        print("Saved API key in Windows Credential Manager under service 'Spacewalk'.")
        return

    if args.live:
        asyncio.run(run_live_demo(args.prompt))
    else:
        asyncio.run(run_mock_demo())


if __name__ == "__main__":
    main()
