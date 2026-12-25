"""Forced rate-limit, handover, idempotency, capability-pause, and switch-back tests for Milestone 5."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from PIL import Image

from spacewalk.agent.loop import TaskState
from spacewalk.config import SpacewalkConfig
from spacewalk.models.cost import SpendCapExceededError
from spacewalk.models.gemini_live import (
    GEMINI_4_LIVE_MODEL,
    GeminiLiveSession,
    LiveSessionSettings,
)
from spacewalk.models.mock_tools import register_mock_tools
from spacewalk.models.ollama_client import (
    OLLAMA_DEFAULT_MODEL,
    OllamaFallbackClient,
    OllamaSettings,
    build_ollama_tools,
)
from spacewalk.models.router import ModelRouter
from spacewalk.policy.audit import AuditLogger
from spacewalk.policy.executor import GuardedExecutor
from spacewalk.policy.models import Capability
from spacewalk.policy.registry import build_default_registry


def test_build_ollama_tools_excludes_forbidden_tools() -> None:
    tools = build_ollama_tools(build_default_registry())
    names = {t["function"]["name"] for t in tools}
    assert "list_tabs" in names
    assert "screenshot" in names
    assert "read_cookies" not in names
    assert "read_saved_credentials" not in names


@pytest.mark.asyncio
async def test_forced_rate_limit_failover_idempotent_handover_and_switch_back(tmp_path: Path) -> None:
    audit_path = tmp_path / "m5_failover.jsonl"
    cfg = SpacewalkConfig(audit_log_path=audit_path)
    executor = GuardedExecutor(config=cfg, audit_logger=AuditLogger(audit_path))
    mock_state = register_mock_tools(executor)

    phase = [0]

    class _Session:
        def __init__(self, p: int) -> None:
            self.p = p
            self.q: asyncio.Queue[Any] = asyncio.Queue()

        async def send_client_content(self, *, turns: Any = None, turn_complete: bool = True) -> None:
            if self.p == 1:
                await self.q.put(
                    SimpleNamespace(
                        tool_call=SimpleNamespace(
                            function_calls=[
                                SimpleNamespace(
                                    id="act-click-1",
                                    name="click",
                                    args={"tab_id": 1, "element_id": "btn-go"},
                                )
                            ]
                        )
                    )
                )
            else:
                await self.q.put(
                    SimpleNamespace(
                        server_content=SimpleNamespace(
                            output_transcription=SimpleNamespace(text="Recovered on Gemini 4 Live."),
                            turn_complete=True,
                        )
                    )
                )

        async def send_tool_response(self, *, function_responses: list[Any]) -> None:
            await self.q.put(
                SimpleNamespace(
                    server_content=SimpleNamespace(
                        output_transcription=SimpleNamespace(text="Clicked btn-go."),
                        turn_complete=True,
                    )
                )
            )

        async def receive(self):
            while True:
                msg = await self.q.get()
                yield msg
                sc = getattr(msg, "server_content", None)
                if sc is not None and getattr(sc, "turn_complete", False):
                    break

    @asynccontextmanager
    async def factory(_model: str, _cfg: Any):
        phase[0] += 1
        if phase[0] == 2:
            raise RuntimeError("429 RESOURCE_EXHAUSTED: quota exceeded")
        yield _Session(phase[0])

    primary = GeminiLiveSession(
        executor=executor,
        config=cfg,
        settings=LiveSessionSettings(reconnect_base_delay_sec=0.0),
        session_factory=factory,
    )

    ollama_calls = [0]
    captured_system_prompts: list[str] = []

    def fake_ollama(payload: dict[str, Any]) -> dict[str, Any]:
        ollama_calls[0] += 1
        captured_system_prompts.append(payload["messages"][0]["content"])
        if ollama_calls[0] == 1:
            return {
                "message": {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        # Attempt to repeat an already-executed action_id
                        {
                            "id": "act-click-1",
                            "function": {"name": "click", "arguments": {"tab_id": 1, "element_id": "btn-go"}},
                        },
                        # New action
                        {
                            "id": "act-read-2",
                            "function": {"name": "read_page", "arguments": {"tab_id": 1}},
                        },
                    ],
                }
            }
        return {"message": {"role": "assistant", "content": "Fallback turn complete."}}

    fallback = OllamaFallbackClient(
        executor=executor,
        config=cfg,
        settings=OllamaSettings(model=OLLAMA_DEFAULT_MODEL),
        chat_transport=fake_ollama,
    )

    now = [1000.0]
    probe_ok = [False]
    transitions: list[str] = []

    async def probe() -> bool:
        return probe_ok[0]

    router = ModelRouter(
        primary=primary,
        fallback=fallback,
        base_backoff_sec=5.0,
        primary_probe=probe,
        on_model_change=transitions.append,
        clock=lambda: now[0],
    )
    state = TaskState(goal="Click btn-go and read page", status="running")

    # 1. Primary runs act-click-1
    r1 = await router.send_turn("Click btn-go", task_state=state)
    assert r1.active_model == GEMINI_4_LIVE_MODEL
    assert r1.used_fallback is False
    assert len(mock_state["clicks"]) == 1

    # 2. Force 429 on primary -> fail over to ollama/qwen3-vl:8b
    await primary.close()
    r2 = await router.send_turn("Read the page", task_state=state)
    assert r2.used_fallback is True
    assert r2.active_model == f"ollama/{OLLAMA_DEFAULT_MODEL}"
    assert transitions == [f"ollama/{OLLAMA_DEFAULT_MODEL}"]
    # Handover packet passed completed actions to Ollama
    assert "TASK STATE HANDOVER" in captured_system_prompts[0]
    assert "act-click-1" in captured_system_prompts[0]
    # Duplicate action_id was NEVER repeated
    assert len(mock_state["clicks"]) == 1
    assert r2.turn.tool_results[0].decision.rule_id == "DUPLICATE_ACTION_ID"
    assert r2.turn.tool_results[1].executed is True

    # 3. Within backoff window: stays on fallback without probing primary
    now[0] += 2.0
    r3 = await router.send_turn("Another quick check", task_state=state)
    assert r3.used_fallback is True
    assert r3.switched_back_to_primary is False

    # 4. After backoff elapses & probe succeeds: switches back to gemini-4-live
    now[0] += 10.0
    probe_ok[0] = True
    r4 = await router.send_turn("Wrap up", task_state=state)
    assert r4.used_fallback is False
    assert r4.switched_back_to_primary is True
    assert r4.active_model == GEMINI_4_LIVE_MODEL
    assert transitions == [f"ollama/{OLLAMA_DEFAULT_MODEL}", GEMINI_4_LIVE_MODEL]
    await primary.close()


@pytest.mark.asyncio
async def test_fallback_pauses_when_lacking_required_capability_and_respects_spend_cap(tmp_path: Path) -> None:
    cfg = SpacewalkConfig(audit_log_path=tmp_path / "m5_cap.jsonl", spending_cap_session_usd=0.01)
    executor = GuardedExecutor(config=cfg, audit_logger=AuditLogger(cfg.audit_log_path))

    # Text-only fallback lacks VISION -> must pause when tool requires VISION or image is passed
    text_only = OllamaFallbackClient(
        executor=executor,
        config=cfg,
        settings=OllamaSettings(model="text-only-model"),
        capabilities=frozenset({Capability.TEXT, Capability.TOOL_CALLING}),
        chat_transport=lambda _p: {
            "message": {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {
                        "id": "shot-1",
                        "function": {
                            "name": "screenshot",
                            "arguments": {"tab_id": 1, "reason": "DOM failed"},
                        },
                    }
                ],
            }
        },
    )

    # Case A: screenshot tool requires VISION
    res, pause = text_only.send_text_turn("Take screenshot")
    assert pause is not None
    assert "vision" in pause.lower()
    assert res.tool_results[0].decision.rule_id == "MISSING_MODEL_CAPABILITY"

    # Case B: passing an image to a text-only fallback pauses immediately
    img = Image.new("RGB", (32, 32), color=(10, 20, 30))
    _, pause_img = text_only.send_text_turn("Describe this", image=img)
    assert pause_img is not None
    assert "VISION" in pause_img

    # Case C: SpendCapExceededError must NOT fail over silently to fallback
    @asynccontextmanager
    async def dummy_factory(_m: str, _c: Any):
        raise AssertionError("Should not connect after spend cap exceeded")
        yield  # pragma: no cover

    primary = GeminiLiveSession(executor=executor, config=cfg, session_factory=dummy_factory)
    primary.spend.totals.session_spend_usd = 0.02  # over $0.01 cap
    router = ModelRouter(primary=primary, fallback=text_only)
    with pytest.raises(SpendCapExceededError):
        await router.send_turn("Should stop at spend cap")


@pytest.mark.asyncio
async def test_router_with_disabled_fallback_raises_primary_error(tmp_path: Path) -> None:
    cfg = SpacewalkConfig(audit_log_path=tmp_path / "m5_nofb.jsonl")
    executor = GuardedExecutor(config=cfg, audit_logger=AuditLogger(cfg.audit_log_path))

    @asynccontextmanager
    async def failing_factory(_m: str, _c: Any):
        raise RuntimeError("429 RESOURCE_EXHAUSTED")
        yield  # pragma: no cover

    primary = GeminiLiveSession(executor=executor, config=cfg, session_factory=failing_factory)
    router = ModelRouter(primary=primary, fallback=None)
    assert router.active_model == GEMINI_4_LIVE_MODEL
    with pytest.raises(RuntimeError, match="429"):
        await router.send_turn("Hello without fallback")
    assert router.is_on_fallback is False
