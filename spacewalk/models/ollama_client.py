"""Ollama fallback client (/api/chat) with vision, tool calling, and capability declarations."""

from __future__ import annotations

import base64
import io
import time
from collections.abc import Callable
from typing import Any

import requests
from PIL import Image
from pydantic import BaseModel, ConfigDict, Field

from spacewalk.agent.loop import TaskState
from spacewalk.config import SpacewalkConfig
from spacewalk.models.gemini_live import (
    SPACEWALK_SYSTEM_INSTRUCTION,
    TurnResult,
    _sanitize_json_schema,
)
from spacewalk.policy.executor import ExecutionResult, GuardedExecutor
from spacewalk.policy.injection import PromptInjectionDetector, TrustBoundary
from spacewalk.policy.models import Capability, RiskLevel, ToolCallRequest
from spacewalk.policy.redaction import Redactor
from spacewalk.policy.registry import ToolRegistry


OLLAMA_DEFAULT_MODEL = "qwen3-vl:8b"
OLLAMA_LOCAL_BASE_URL = "http://127.0.0.1:11434"
OLLAMA_CLOUD_BASE_URL = "https://ollama.com"

OLLAMA_QWEN3_VL_CAPABILITIES: frozenset[Capability] = frozenset(
    {
        Capability.TEXT,
        Capability.TOOL_CALLING,
        Capability.VISION,
    }
)


class OllamaSettings(BaseModel):
    """Configuration for the Ollama fallback model."""

    model_config = ConfigDict(extra="forbid")

    model: str = OLLAMA_DEFAULT_MODEL
    base_url: str = OLLAMA_LOCAL_BASE_URL
    num_ctx: int = Field(default=16384, ge=2048, le=262144)
    temperature: float = Field(default=0.1, ge=0.0, le=2.0)
    timeout_sec: float = Field(default=60.0, gt=0.0)
    api_key: str | None = None  # Only used if targeting https://ollama.com directly


def build_ollama_tools(registry: ToolRegistry) -> list[dict[str, Any]]:
    """Export all non-forbidden tools from ToolRegistry in Ollama /api/chat format."""
    tools: list[dict[str, Any]] = []
    for spec in registry.list_tools():
        if spec.risk_level == RiskLevel.FORBIDDEN:
            continue
        params = _sanitize_json_schema(spec.args_schema.model_json_schema())
        tools.append(
            {
                "type": "function",
                "function": {
                    "name": spec.name,
                    "description": spec.description,
                    "parameters": params,
                },
            }
        )
    return tools


ChatTransport = Callable[[dict[str, Any]], dict[str, Any]]


class OllamaFallbackClient:
    """Fallback model client using Ollama /api/chat (local or cloud) with Spacewalk guardrails."""

    def __init__(
        self,
        *,
        executor: GuardedExecutor,
        config: SpacewalkConfig | None = None,
        settings: OllamaSettings | None = None,
        capabilities: frozenset[Capability] | None = None,
        chat_transport: ChatTransport | None = None,
    ) -> None:
        self.executor = executor
        self.config = config or executor.config
        self.settings = settings or OllamaSettings()
        self.capabilities = (
            capabilities if capabilities is not None else OLLAMA_QWEN3_VL_CAPABILITIES
        )
        self._chat_transport = chat_transport
        self.redactor = Redactor()
        self.injection_detector = PromptInjectionDetector()

    @property
    def active_model_id(self) -> str:
        return f"ollama/{self.settings.model}"

    def is_available(self, timeout_sec: float = 2.0) -> bool:
        """Check whether the configured Ollama server is reachable."""
        if self._chat_transport is not None:
            return True
        try:
            resp = requests.get(
                f"{self.settings.base_url.rstrip('/')}/api/tags",
                timeout=timeout_sec,
            )
            return resp.status_code == 200
        except Exception:
            return False

    def _post_chat(self, payload: dict[str, Any]) -> dict[str, Any]:
        if self._chat_transport is not None:
            return self._chat_transport(payload)
        headers = {"Content-Type": "application/json"}
        if self.settings.api_key:
            headers["Authorization"] = f"Bearer {self.settings.api_key}"
        resp = requests.post(
            f"{self.settings.base_url.rstrip('/')}/api/chat",
            json=payload,
            headers=headers,
            timeout=self.settings.timeout_sec,
        )
        resp.raise_for_status()
        return resp.json()

    def send_text_turn(
        self,
        user_text: str,
        *,
        handover_state: TaskState | None = None,
        image: Image.Image | None = None,
        max_tool_rounds: int = 4,
    ) -> tuple[TurnResult, str | None]:
        """Run a guarded turn on Ollama; returns (TurnResult, pause_reason_if_capability_missing)."""
        if self.executor.kill_switch.is_triggered:
            raise RuntimeError("Kill switch is active; cannot run Ollama turn.")

        if image is not None and Capability.VISION not in self.capabilities:
            pause_reason = (
                f"Fallback model '{self.active_model_id}' lacks VISION capability "
                "required to inspect this screenshot. Pausing task for user."
            )
            return (
                TurnResult(
                    model_id=self.active_model_id,
                    transcript=pause_reason,
                    session_spend_usd=self.executor.session_spend_usd,
                ),
                pause_reason,
            )

        safe_user_text, _ = self.redactor.redact_text(user_text)
        framed_user = TrustBoundary.render_for_model(
            TrustBoundary.user_instruction(safe_user_text)
        )

        system_prompt = SPACEWALK_SYSTEM_INSTRUCTION
        if handover_state is not None:
            completed_summary = [
                f"{s.action_id}:{s.tool_name}({s.verdict})"
                for s in handover_state.steps
            ]
            system_prompt += (
                "\n\n[TASK STATE HANDOVER]\n"
                f"Goal: {handover_state.goal}\n"
                f"Already completed actions (DO NOT REPEAT): {completed_summary}\n"
                f"Last observation: {handover_state.last_observation_summary}\n"
            )

        user_msg: dict[str, Any] = {"role": "user", "content": framed_user}
        if image is not None:
            buf = io.BytesIO()
            image.convert("RGB").save(buf, format="JPEG", quality=75)
            user_msg["images"] = [base64.b64encode(buf.getvalue()).decode("ascii")]

        messages: list[dict[str, Any]] = [
            {"role": "system", "content": system_prompt},
            user_msg,
        ]
        tools = build_ollama_tools(self.executor.policy.registry)

        tool_results: list[ExecutionResult] = []
        injection_warnings: list[str] = []
        final_text = ""
        pause_reason: str | None = None

        for _round in range(max_tool_rounds):
            payload = {
                "model": self.settings.model,
                "messages": messages,
                "tools": tools,
                "stream": False,
                "options": {
                    "num_ctx": self.settings.num_ctx,
                    "temperature": self.settings.temperature,
                },
            }
            data = self._post_chat(payload)
            msg = data.get("message") or {}
            content = str(msg.get("content") or "")
            tool_calls = msg.get("tool_calls") or []

            if content:
                final_text = content

            if not tool_calls:
                break

            messages.append(msg)

            for idx, tc in enumerate(tool_calls):
                fn = tc.get("function") or {}
                tool_name = str(fn.get("name") or "")
                raw_args = dict(fn.get("arguments") or {})
                action_id = str(
                    tc.get("id")
                    or fn.get("action_id")
                    or f"ollama-{tool_name}-{idx}-{int(time.time() * 1000)}"
                )

                req = ToolCallRequest(
                    action_id=action_id,
                    tool_name=tool_name,
                    arguments=raw_args,
                    provenance=self.active_model_id,
                )
                exec_res = self.executor.execute(
                    req,
                    active_model_capabilities=self.capabilities,
                )
                tool_results.append(exec_res)

                if exec_res.decision.rule_id == "MISSING_MODEL_CAPABILITY":
                    pause_reason = exec_res.decision.reason
                    self.executor.audit.log(
                        "fallback_capability_pause",
                        model=self.active_model_id,
                        tool_name=tool_name,
                        reason=pause_reason,
                    )
                    break

                raw_out = (
                    exec_res.output
                    if exec_res.executed or exec_res.dry_run
                    else {
                        "blocked": True,
                        "error": exec_res.error,
                        "rule_id": exec_res.decision.rule_id,
                    }
                )
                redacted_out, _ = self.redactor.redact_value(raw_out)
                untrusted = TrustBoundary.untrusted_content(
                    text=str(redacted_out),
                    source=f"tool:{tool_name}",
                    provenance=action_id,
                )
                findings = self.injection_detector.scan(untrusted)
                if findings:
                    injection_warnings.extend(f.pattern_id for f in findings)
                    self.executor.audit.log(
                        "injection_flagged_in_tool_output",
                        tool_name=tool_name,
                        action_id=action_id,
                        findings=[f.pattern_id for f in findings],
                    )

                messages.append(
                    {
                        "role": "tool",
                        "content": TrustBoundary.render_for_model(untrusted),
                    }
                )

            if pause_reason is not None:
                break

        raw_reply = pause_reason if pause_reason else final_text.strip()
        _, safe_reply, leak_cats = self.executor.policy.check_reply_for_leaks(raw_reply)
        if leak_cats:
            self.executor.audit.log("reply_leak_blocked", categories=leak_cats)

        return (
            TurnResult(
                model_id=self.active_model_id,
                transcript=safe_reply,
                tool_results=tool_results,
                leaks_redacted=leak_cats,
                injection_warnings=injection_warnings,
                session_spend_usd=self.executor.session_spend_usd,
            ),
            pause_reason,
        )
