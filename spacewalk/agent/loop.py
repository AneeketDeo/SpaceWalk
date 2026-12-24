"""Observe -> Decide -> Check Policy -> Act -> Verify loop with 2-failure pause."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from spacewalk.policy.executor import ExecutionResult, GuardedExecutor
from spacewalk.policy.models import Capability, ToolCallRequest


class StepRecord(BaseModel):
    """Audit-ready summary of a single executed or blocked agent step."""

    model_config = ConfigDict(extra="forbid")

    step_index: int
    action_id: str
    tool_name: str
    verdict: str
    executed: bool
    dry_run: bool = False
    verified: bool = False
    detail: str = ""


class TaskState(BaseModel):
    """Structured task state (also used for Gemini <-> Ollama handover in Milestone 5)."""

    model_config = ConfigDict(extra="forbid")

    goal: str
    status: Literal["idle", "running", "paused_for_user", "completed", "halted"] = "idle"
    active_model: str = "gemini-4-live"
    consecutive_failures: int = 0
    steps: list[StepRecord] = Field(default_factory=list)
    last_observation_summary: str = ""
    pause_reason: str = ""


ObserverFn = Callable[[], dict[str, Any]]
DeciderFn = Callable[[TaskState, dict[str, Any]], ToolCallRequest | None]
VerifierFn = Callable[[dict[str, Any], ToolCallRequest, ExecutionResult, dict[str, Any]], tuple[bool, str]]


class AgentLoop:
    """Runs Observe -> Decide -> Check Policy -> Act -> Verify and asks the user after 2 failures."""

    def __init__(
        self,
        *,
        executor: GuardedExecutor,
        observer: ObserverFn,
        decider: DeciderFn,
        verifier: VerifierFn,
        active_model: str = "gemini-4-live",
        active_model_capabilities: frozenset[Capability] | None = None,
        on_state_change: Callable[[TaskState], None] | None = None,
    ) -> None:
        self.executor = executor
        self.observer = observer
        self.decider = decider
        self.verifier = verifier
        self.active_model = active_model
        self.active_model_capabilities = active_model_capabilities
        self.on_state_change = on_state_change

    def run(self, goal: str, *, max_iterations: int | None = None) -> TaskState:
        """Run the agent loop until completion, kill switch, step cap, or 2 consecutive failures."""
        state = TaskState(
            goal=goal,
            status="running",
            active_model=self.active_model,
        )
        self._notify(state)

        limit = max_iterations or self.executor.config.max_steps_per_task
        max_fail = self.executor.config.max_consecutive_failures

        for step_idx in range(1, limit + 1):
            if self.executor.kill_switch.is_triggered:
                state.status = "halted"
                state.pause_reason = f"Kill switch engaged: {self.executor.kill_switch.reason}"
                self._notify(state)
                return state

            # 1. OBSERVE
            before_obs = self.observer()
            state.last_observation_summary = str(before_obs.get("summary", ""))[:500]

            # 2. DECIDE
            proposal = self.decider(state, before_obs)
            if proposal is None:
                state.status = "completed"
                self._notify(state)
                return state

            # 3. CHECK POLICY & 4. ACT (inside GuardedExecutor)
            exec_res = self.executor.execute(
                proposal,
                active_model_capabilities=self.active_model_capabilities,
            )

            # 5. VERIFY
            if exec_res.executed or exec_res.dry_run:
                after_obs = self.observer()
                verified, detail = self.verifier(before_obs, proposal, exec_res, after_obs)
            else:
                verified = False
                detail = exec_res.error or exec_res.decision.reason

            state.steps.append(
                StepRecord(
                    step_index=step_idx,
                    action_id=proposal.action_id,
                    tool_name=proposal.tool_name,
                    verdict=exec_res.decision.verdict.value,
                    executed=exec_res.executed,
                    dry_run=exec_res.dry_run,
                    verified=verified,
                    detail=detail,
                )
            )

            if verified:
                state.consecutive_failures = 0
            else:
                state.consecutive_failures += 1
                if state.consecutive_failures >= max_fail:
                    state.status = "paused_for_user"
                    state.pause_reason = (
                        f"Paused after {state.consecutive_failures} consecutive failures. "
                        f"Last error: {detail}"
                    )
                    self.executor.audit.log(
                        "agent_paused_for_user",
                        goal=goal,
                        consecutive_failures=state.consecutive_failures,
                        reason=state.pause_reason,
                    )
                    self._notify(state)
                    return state

            self._notify(state)

        state.status = "paused_for_user"
        state.pause_reason = f"Reached max iterations ({limit}) without finishing."
        self._notify(state)
        return state

    def _notify(self, state: TaskState) -> None:
        if self.on_state_change is not None:
            self.on_state_change(state)
