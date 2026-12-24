"""Guarded tool executor enforcing policy, confirmation, TOCTOU, dry-run, and audit."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from pydantic import BaseModel, ConfigDict

from spacewalk.config import SpacewalkConfig
from spacewalk.policy.audit import AuditLogger
from spacewalk.policy.engine import PolicyEngine
from spacewalk.policy.kill_switch import KillSwitch
from spacewalk.policy.models import (
    Capability,
    PolicyDecision,
    TargetFingerprint,
    ToolCallRequest,
    Verdict,
)


ToolHandler = Callable[[dict[str, Any]], Any]
ConfirmCallback = Callable[[PolicyDecision], bool]
TargetFetcher = Callable[[TargetFingerprint], TargetFingerprint]


class ExecutionResult(BaseModel):
    """Outcome of attempting to execute a tool call through GuardedExecutor."""

    model_config = ConfigDict(extra="forbid")

    action_id: str
    tool_name: str
    executed: bool
    dry_run: bool = False
    decision: PolicyDecision
    output: Any = None
    error: str | None = None


class GuardedExecutor:
    """Single choke point through which every tool call must pass."""

    def __init__(
        self,
        *,
        config: SpacewalkConfig,
        policy_engine: PolicyEngine | None = None,
        kill_switch: KillSwitch | None = None,
        audit_logger: AuditLogger | None = None,
        confirm_callback: ConfirmCallback | None = None,
        target_fetcher: TargetFetcher | None = None,
        hands_free_voice_confirm: bool = False,
    ) -> None:
        self.config = config
        self.policy = policy_engine or PolicyEngine(config=config)
        self.kill_switch = kill_switch or KillSwitch(
            hotkey=config.kill_switch_hotkey,
            on_trigger=self._on_kill_switch,
        )
        self.audit = audit_logger or AuditLogger(config.audit_log_path)
        self.confirm_callback = confirm_callback
        self.target_fetcher = target_fetcher
        self.hands_free_voice_confirm = hands_free_voice_confirm

        self.executed_action_ids: set[str] = set()
        self.pending_actions: dict[str, tuple[ToolCallRequest, PolicyDecision]] = {}
        self.steps_taken: int = 0
        self.session_spend_usd: float = 0.0
        self.daily_spend_usd: float = 0.0
        self._handlers: dict[str, ToolHandler] = {}
        self.register_handler("confirm_pending_action", self._handle_confirm_pending)
        self.register_handler("cancel_pending_action", self._handle_cancel_pending)

    def _handle_confirm_pending(self, args: dict[str, Any]) -> dict[str, Any]:
        pending_id = str(args["action_id"])
        entry = self.pending_actions.pop(pending_id, None)
        if entry is None:
            return {"status": "not_found", "error": f"No pending action with id '{pending_id}'."}
        req, decision = entry
        self.audit.log(
            "user_confirmation",
            action_id=req.action_id,
            tool_name=req.tool_name,
            approved=True,
            via="voice_hands_free",
            prompt=decision.confirmation_prompt,
        )
        exec_res = self._run_approved_request(req, decision)
        return {
            "status": "executed" if exec_res.executed else "failed",
            "action_id": req.action_id,
            "tool_name": req.tool_name,
            "output": exec_res.output,
            "error": exec_res.error,
        }

    def _handle_cancel_pending(self, args: dict[str, Any]) -> dict[str, Any]:
        pending_id = str(args["action_id"])
        entry = self.pending_actions.pop(pending_id, None)
        if entry is None:
            return {"status": "not_found", "error": f"No pending action with id '{pending_id}'."}
        req, decision = entry
        self.audit.log(
            "user_confirmation",
            action_id=req.action_id,
            tool_name=req.tool_name,
            approved=False,
            via="voice_hands_free",
            prompt=decision.confirmation_prompt,
        )
        return {"status": "cancelled", "action_id": req.action_id, "tool_name": req.tool_name}

    def _on_kill_switch(self, reason: str) -> None:
        self.audit.log("kill_switch_triggered", reason=reason)

    def register_handler(self, tool_name: str, handler: ToolHandler) -> None:
        self._handlers[tool_name] = handler

    def execute(
        self,
        request: ToolCallRequest,
        *,
        active_model_capabilities: frozenset[Capability] | None = None,
    ) -> ExecutionResult:
        """Evaluate policy, confirm if required, re-verify target, and execute (or dry-run)."""
        decision = self.policy.evaluate(
            request,
            kill_switch_active=self.kill_switch.is_triggered,
            steps_taken=self.steps_taken,
            session_spend_usd=self.session_spend_usd,
            daily_spend_usd=self.daily_spend_usd,
            executed_action_ids=self.executed_action_ids,
            active_model_capabilities=active_model_capabilities,
        )

        self.audit.log(
            "policy_decision",
            action_id=request.action_id,
            tool_name=request.tool_name,
            verdict=decision.verdict.value,
            rule_id=decision.rule_id,
            reason=decision.reason,
            arguments=decision.redacted_arguments,
        )

        if decision.verdict == Verdict.DENY:
            return ExecutionResult(
                action_id=request.action_id,
                tool_name=request.tool_name,
                executed=False,
                decision=decision,
                error=decision.reason,
            )

        if decision.verdict == Verdict.DRY_RUN:
            self.steps_taken += 1
            self.audit.log(
                "tool_dry_run",
                action_id=request.action_id,
                tool_name=request.tool_name,
                arguments=decision.redacted_arguments,
            )
            return ExecutionResult(
                action_id=request.action_id,
                tool_name=request.tool_name,
                executed=False,
                dry_run=True,
                decision=decision,
                output={"simulated": True, "tool": request.tool_name},
            )

        if decision.verdict == Verdict.REQUIRE_CONFIRMATION:
            if self.hands_free_voice_confirm:
                self.pending_actions[request.action_id] = (request, decision)
                self.audit.log(
                    "confirmation_queued_for_voice",
                    action_id=request.action_id,
                    tool_name=request.tool_name,
                    prompt=decision.confirmation_prompt,
                )
                return ExecutionResult(
                    action_id=request.action_id,
                    tool_name=request.tool_name,
                    executed=False,
                    decision=decision,
                    output={
                        "status": "confirmation_required",
                        "action_id": request.action_id,
                        "prompt": decision.confirmation_prompt,
                        "instruction": (
                            "Ask the user aloud to confirm this action. "
                            "Once they say yes, call confirm_pending_action(action_id). "
                            "If they say no, call cancel_pending_action(action_id)."
                        ),
                    },
                    error=None,
                )

            approved = False
            if self.confirm_callback is not None:
                approved = bool(self.confirm_callback(decision))
            self.audit.log(
                "user_confirmation",
                action_id=request.action_id,
                tool_name=request.tool_name,
                approved=approved,
                prompt=decision.confirmation_prompt,
            )
            if not approved:
                return ExecutionResult(
                    action_id=request.action_id,
                    tool_name=request.tool_name,
                    executed=False,
                    decision=decision,
                    error="User declined confirmation.",
                )

        return self._run_approved_request(request, decision)

    def _run_approved_request(
        self, request: ToolCallRequest, decision: PolicyDecision
    ) -> ExecutionResult:
        # Re-check kill switch right before acting
        if self.kill_switch.is_triggered:
            return ExecutionResult(
                action_id=request.action_id,
                tool_name=request.tool_name,
                executed=False,
                decision=decision,
                error="Halted by kill switch prior to execution.",
            )

        # TOCTOU guard: re-verify target still matches right before acting
        if request.target is not None and self.target_fetcher is not None:
            current_target = self.target_fetcher(request.target)
            still_matches, mismatch_reason = self.policy.verify_target_still_matches(
                request.target, current_target
            )
            if not still_matches:
                self.audit.log(
                    "toctou_mismatch",
                    action_id=request.action_id,
                    tool_name=request.tool_name,
                    reason=mismatch_reason,
                )
                return ExecutionResult(
                    action_id=request.action_id,
                    tool_name=request.tool_name,
                    executed=False,
                    decision=decision,
                    error=f"Target verification failed before acting: {mismatch_reason}",
                )

        handler = self._handlers.get(request.tool_name)
        if handler is None:
            return ExecutionResult(
                action_id=request.action_id,
                tool_name=request.tool_name,
                executed=False,
                decision=decision,
                error=f"No handler registered for tool '{request.tool_name}'.",
            )

        try:
            output = handler(request.arguments)
        except Exception as exc:
            self.audit.log(
                "tool_error",
                action_id=request.action_id,
                tool_name=request.tool_name,
                error=str(exc),
            )
            return ExecutionResult(
                action_id=request.action_id,
                tool_name=request.tool_name,
                executed=False,
                decision=decision,
                error=f"Tool '{request.tool_name}' failed: {exc}",
            )

        self.executed_action_ids.add(request.action_id)
        self.steps_taken += 1
        self.session_spend_usd += request.estimated_cost_usd
        self.daily_spend_usd += request.estimated_cost_usd

        self.audit.log(
            "tool_executed",
            action_id=request.action_id,
            tool_name=request.tool_name,
            arguments=decision.redacted_arguments,
            cost_usd=request.estimated_cost_usd,
        )
        return ExecutionResult(
            action_id=request.action_id,
            tool_name=request.tool_name,
            executed=True,
            decision=decision,
            output=output,
        )
