"""ModelRouter: primary Gemini 4 Live -> Ollama fallback with backoff, structured handover, and switch-back."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from typing import Any

from PIL import Image
from pydantic import BaseModel, ConfigDict, Field

from spacewalk.agent.loop import StepRecord, TaskState
from spacewalk.models.cost import SpendCapExceededError
from spacewalk.models.gemini_live import GeminiLiveSession, RateLimitError, TurnResult
from spacewalk.models.ollama_client import OllamaFallbackClient


class HandoverRecord(BaseModel):
    """Structured record of a primary <-> fallback model transition."""

    model_config = ConfigDict(extra="forbid")

    from_model: str
    to_model: str
    reason: str
    completed_action_ids: list[str] = Field(default_factory=list)
    backoff_until_monotonic: float = 0.0


class RouterTurnResult(BaseModel):
    """Outcome of a routed turn, including active model, failover/recovery info, and pause state."""

    model_config = ConfigDict(extra="forbid")

    turn: TurnResult
    active_model: str
    used_fallback: bool = False
    switched_back_to_primary: bool = False
    paused_for_user: bool = False
    pause_reason: str = ""
    handover: HandoverRecord | None = None


PrimaryProbeFn = Callable[[], Awaitable[bool]]


def _is_failover_error(exc: Exception) -> bool:
    if isinstance(exc, (RateLimitError, ConnectionError, TimeoutError, OSError)):
        return True
    msg = str(exc).lower()
    return any(
        needle in msg
        for needle in (
            "429",
            "503",
            "502",
            "504",
            "resource_exhausted",
            "quota",
            "rate_limit",
            "unavailable",
            "offline",
            "connection",
            "timeout",
            "1011",
        )
    )


class ModelRouter:
    """Routes turns to Gemini 4 Live with automatic Ollama fallback, backoff, and structured handover."""

    def __init__(
        self,
        *,
        primary: GeminiLiveSession,
        fallback: OllamaFallbackClient | None = None,
        base_backoff_sec: float = 2.0,
        max_backoff_sec: float = 60.0,
        primary_probe: PrimaryProbeFn | None = None,
        on_model_change: Callable[[str], None] | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.primary = primary
        self.fallback = fallback
        self.base_backoff_sec = base_backoff_sec
        self.max_backoff_sec = max_backoff_sec
        self._primary_probe = primary_probe
        self.on_model_change = on_model_change
        self._clock = clock or time.monotonic

        self._on_fallback: bool = False
        self._consecutive_primary_failures: int = 0
        self._backoff_until: float = 0.0
        self.handover_history: list[HandoverRecord] = []

    @property
    def active_model(self) -> str:
        if self._on_fallback and self.fallback is not None:
            return self.fallback.active_model_id
        return self.primary.active_model_id

    @property
    def is_on_fallback(self) -> bool:
        return self._on_fallback

    def _set_mode(self, on_fallback: bool) -> None:
        changed = self._on_fallback != on_fallback
        self._on_fallback = on_fallback
        if changed and self.on_model_change is not None:
            self.on_model_change(self.active_model)

    async def _probe_primary_recovery(self) -> bool:
        if self._primary_probe is not None:
            return await self._primary_probe()
        try:
            await self.primary.connect()
            return True
        except Exception:
            return False

    async def send_turn(
        self,
        user_text: str,
        *,
        task_state: TaskState | None = None,
        image: Image.Image | None = None,
    ) -> RouterTurnResult:
        """Execute a turn on primary, failing over to Ollama on rate-limit/outage and switching back after backoff."""
        state = task_state or TaskState(goal=user_text, status="running", active_model=self.active_model)
        now = self._clock()
        switched_back = False
        handover: HandoverRecord | None = None

        # Check if backoff has elapsed and primary is healthy again -> switch back!
        if self._on_fallback and self.fallback is not None and now >= self._backoff_until:
            if await self._probe_primary_recovery():
                prev_model = self.fallback.active_model_id
                self._consecutive_primary_failures = 0
                self._backoff_until = 0.0
                self._set_mode(False)
                switched_back = True
                handover = HandoverRecord(
                    from_model=prev_model,
                    to_model=self.primary.active_model_id,
                    reason="primary_recovered_after_backoff",
                    completed_action_ids=sorted(self.primary.executor.executed_action_ids),
                )
                self.handover_history.append(handover)
                self.primary.executor.audit.log(
                    "model_switched_back",
                    from_model=handover.from_model,
                    to_model=handover.to_model,
                    completed_actions=len(handover.completed_action_ids),
                )
            else:
                # Primary still unavailable -> extend exponential backoff
                self._consecutive_primary_failures += 1
                delay = min(
                    self.max_backoff_sec,
                    self.base_backoff_sec * (2 ** max(0, self._consecutive_primary_failures - 1)),
                )
                self._backoff_until = now + delay

        # Try Primary (Gemini 4 Live)
        if not self._on_fallback:
            try:
                prompt_for_primary = user_text
                if switched_back and self.fallback is not None and state.steps:
                    completed = [f"{s.action_id}:{s.tool_name}" for s in state.steps]
                    prompt_for_primary = (
                        f"[HANDOVER FROM {self.fallback.active_model_id}] "
                        f"Already completed actions (DO NOT REPEAT): {completed}.\n{user_text}"
                    )
                turn = await self.primary.send_text_turn(prompt_for_primary)
                self._record_steps_into_state(state, turn)
                state.active_model = self.primary.active_model_id
                return RouterTurnResult(
                    turn=turn,
                    active_model=self.primary.active_model_id,
                    used_fallback=False,
                    switched_back_to_primary=switched_back,
                    handover=handover,
                )
            except SpendCapExceededError:
                # Spending cap is a user guardrail, not an outage -> do not silently bypass
                raise
            except Exception as exc:
                if self.fallback is None or not _is_failover_error(exc):
                    raise
                self._consecutive_primary_failures += 1
                delay = min(
                    self.max_backoff_sec,
                    self.base_backoff_sec * (2 ** (self._consecutive_primary_failures - 1)),
                )
                self._backoff_until = self._clock() + delay
                prev_model = self.primary.active_model_id
                self._set_mode(True)
                handover = HandoverRecord(
                    from_model=prev_model,
                    to_model=self.fallback.active_model_id,
                    reason=f"primary_failover: {exc}",
                    completed_action_ids=sorted(self.primary.executor.executed_action_ids),
                    backoff_until_monotonic=self._backoff_until,
                )
                self.handover_history.append(handover)
                self.primary.executor.audit.log(
                    "model_failover",
                    from_model=handover.from_model,
                    to_model=handover.to_model,
                    reason=handover.reason,
                    backoff_sec=delay,
                    completed_actions=len(handover.completed_action_ids),
                )

        if self.fallback is None:
            raise RuntimeError("Primary model unavailable and fallback is disabled.")

        # Fallback (Ollama) with structured TaskState handover
        turn, pause_reason = await asyncio.to_thread(
            self.fallback.send_text_turn,
            user_text,
            handover_state=state,
            image=image,
        )
        self._record_steps_into_state(state, turn)
        state.active_model = self.fallback.active_model_id
        if pause_reason:
            state.status = "paused_for_user"
            state.pause_reason = pause_reason

        return RouterTurnResult(
            turn=turn,
            active_model=self.fallback.active_model_id,
            used_fallback=True,
            paused_for_user=bool(pause_reason),
            pause_reason=pause_reason or "",
            handover=handover,
        )

    @staticmethod
    def _record_steps_into_state(state: TaskState, turn: TurnResult) -> None:
        base_idx = len(state.steps)
        for offset, res in enumerate(turn.tool_results, start=1):
            state.steps.append(
                StepRecord(
                    step_index=base_idx + offset,
                    action_id=res.action_id,
                    tool_name=res.tool_name,
                    verdict=res.decision.verdict.value,
                    executed=res.executed,
                    dry_run=res.dry_run,
                    verified=res.executed,
                    detail=res.error or res.decision.rule_id,
                )
            )
