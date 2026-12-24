"""Runnable Milestone 5 demo: Forced 429 rate-limit failover to Ollama, idempotent handover, capability pause, and switch-back."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from spacewalk.agent.loop import TaskState
from spacewalk.config import SpacewalkConfig
from spacewalk.models.gemini_live import GeminiLiveSession, LiveSessionSettings
from spacewalk.models.mock_tools import register_mock_tools
from spacewalk.models.ollama_client import OllamaFallbackClient, OllamaSettings
from spacewalk.models.router import ModelRouter
from spacewalk.policy.audit import AuditLogger
from spacewalk.policy.executor import GuardedExecutor
from spacewalk.policy.models import Capability


class _ForcedRateLimitGemini:
    """Simulates Gemini 4 Live succeeding on Turn 1, hitting 429 on Turn 2, and recovering on Turn 3."""

    def __init__(self) -> None:
        self.phase = 0

    @asynccontextmanager
    async def connect(self, _model: str, _cfg: Any):
        self.phase += 1
        if self.phase == 2:
            raise RuntimeError("429 RESOURCE_EXHAUSTED: rate limit exceeded")
        yield _ScriptedSession(self.phase)


class _ScriptedSession:
    def __init__(self, phase: int) -> None:
        self.phase = phase
        self._q: asyncio.Queue[Any] = asyncio.Queue()

    async def send_client_content(self, *, turns: Any = None, turn_complete: bool = True) -> None:
        if self.phase == 1:
            await self._q.put(
                SimpleNamespace(
                    tool_call=SimpleNamespace(
                        function_calls=[
                            SimpleNamespace(id="act-click-1", name="click", args={"tab_id": 1, "element_id": "btn-1"})
                        ]
                    )
                )
            )
        else:
            await self._q.put(
                SimpleNamespace(
                    server_content=SimpleNamespace(
                        output_transcription=SimpleNamespace(
                            text="Back on Gemini 4 Live after backoff recovery; continuing cleanly."
                        ),
                        turn_complete=True,
                    )
                )
            )

    async def send_tool_response(self, *, function_responses: list[Any]) -> None:
        await self._q.put(
            SimpleNamespace(
                server_content=SimpleNamespace(
                    output_transcription=SimpleNamespace(text="Clicked btn-1 on Gemini 4 Live."),
                    turn_complete=True,
                )
            )
        )

    async def receive(self):
        while True:
            msg = await self._q.get()
            yield msg
            sc = getattr(msg, "server_content", None)
            if sc is not None and getattr(sc, "turn_complete", False):
                break


async def run_demo() -> None:
    print("=== Spacewalk Milestone 5 Demo (Ollama Fallback, Handover, Forced 429) ===")
    audit_path = Path("audit/milestone5_demo.jsonl")
    if audit_path.exists():
        audit_path.unlink()

    cfg = SpacewalkConfig(audit_log_path=audit_path)
    executor = GuardedExecutor(config=cfg, audit_logger=AuditLogger(audit_path))
    mock_state = register_mock_tools(executor)

    fake_clock = [100.0]
    model_transitions: list[str] = []

    gemini_sim = _ForcedRateLimitGemini()
    primary = GeminiLiveSession(
        executor=executor,
        config=cfg,
        settings=LiveSessionSettings(reconnect_base_delay_sec=0.0),
        session_factory=gemini_sim.connect,
    )

    # Simulated Ollama qwen3-vl:8b that attempts to repeat act-click-1 (must be blocked by ledger!) and then runs read_page
    ollama_round = [0]

    def _mock_ollama_chat(payload: dict[str, Any]) -> dict[str, Any]:
        ollama_round[0] += 1
        if ollama_round[0] == 1:
            return {
                "message": {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "act-click-1",  # already ran on Gemini!
                            "function": {
                                "name": "click",
                                "arguments": {"tab_id": 1, "element_id": "btn-1"},
                            },
                        },
                        {
                            "id": "act-read-2",
                            "function": {
                                "name": "read_page",
                                "arguments": {"tab_id": 1},
                            },
                        },
                    ],
                }
            }
        return {
            "message": {
                "role": "assistant",
                "content": "Continued on ollama/qwen3-vl:8b: skipped duplicate click and read mock page.",
            }
        }

    fallback = OllamaFallbackClient(
        executor=executor,
        config=cfg,
        settings=OllamaSettings(model="qwen3-vl:8b"),
        chat_transport=_mock_ollama_chat,
    )

    probe_ready = [False]

    async def _probe() -> bool:
        return probe_ready[0]

    router = ModelRouter(
        primary=primary,
        fallback=fallback,
        base_backoff_sec=5.0,
        primary_probe=_probe,
        on_model_change=model_transitions.append,
        clock=lambda: fake_clock[0],
    )

    task_state = TaskState(goal="Click btn-1 then read page", status="running")

    # Turn 1: Primary gemini-4-live executes act-click-1
    r1 = await router.send_turn("Click btn-1", task_state=task_state)
    print(f"[1] Turn 1 active_model={r1.active_model} clicks_count={len(mock_state['clicks'])} -> {r1.turn.transcript}")

    # Turn 2: Force 429 on Gemini -> failover to ollama/qwen3-vl:8b with structured handover
    await primary.close()
    r2 = await router.send_turn("Now read the page", task_state=task_state)
    dup_rules = [res.decision.rule_id for res in r2.turn.tool_results]
    print(f"[2] Turn 2 (forced 429) active_model={r2.active_model} used_fallback={r2.used_fallback}")
    print(f"[2b] Idempotency check: clicks_count still {len(mock_state['clicks'])}, tool_rules={dup_rules}")
    print(f"[2c] Fallback reply: {r2.turn.transcript}")

    # Turn 3: Advance clock past backoff & mark primary healthy -> switch back to gemini-4-live
    fake_clock[0] += 10.0
    probe_ready[0] = True
    r3 = await router.send_turn("Summarize status", task_state=task_state)
    print(f"[3] Turn 3 recovered: active_model={r3.active_model} switched_back={r3.switched_back_to_primary}")
    print(f"[3b] Model badge transitions: {model_transitions}")

    # Capability pause check: text-only fallback trying screenshot -> pauses task
    text_only_fallback = OllamaFallbackClient(
        executor=executor,
        config=cfg,
        settings=OllamaSettings(model="text-only-test"),
        capabilities=frozenset({Capability.TEXT, Capability.TOOL_CALLING}),
        chat_transport=lambda _p: {
            "message": {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {
                        "id": "act-shot-3",
                        "function": {
                            "name": "screenshot",
                            "arguments": {"tab_id": 1, "reason": "need visual check"},
                        },
                    }
                ],
            }
        },
    )
    _, pause_reason = text_only_fallback.send_text_turn("Take a screenshot", handover_state=task_state)
    print(f"[4] Missing-capability pause: {pause_reason}")

    await primary.close()


if __name__ == "__main__":
    asyncio.run(run_demo())
