"""Deterministic code-enforced PolicyEngine for Spacewalk."""

from __future__ import annotations

import re
from urllib.parse import urlparse

from pydantic import ValidationError

from spacewalk.config import SpacewalkConfig
from spacewalk.policy.models import (
    Capability,
    PolicyDecision,
    RiskLevel,
    TargetFingerprint,
    ToolCallRequest,
    Verdict,
)
from spacewalk.policy.redaction import Redactor, is_capture_blocked
from spacewalk.policy.registry import ToolRegistry, build_default_registry


_ELEVATION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\brunas\b"),
    re.compile(r"(?i)\b-verb\s+runas\b"),
    re.compile(r"(?i)\b(?:sudo|gsudo|elevate)\b"),
    re.compile(r"(?i)\bnet\s+localgroup\s+administrators\b"),
)

_SECURITY_TAMPER_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\bset-mppreference\b"),
    re.compile(r"(?i)\bdisablerealtimemonitoring\b"),
    re.compile(r"(?i)\badd-mppreference\s+-exclusion"),
    re.compile(r"(?i)\bnetsh\s+advfirewall\s+set\b.*\bstate\s+off\b"),
    re.compile(r"(?i)\bsc(?:\.exe)?\s+(?:stop|config|delete)\s+(?:windefend|mpssvc|sense)\b"),
    re.compile(r"(?i)\btaskkill\b.*\b(?:msmpeng|securityhealth|defender)\b"),
)

_CREDENTIAL_ACCESS_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\bcmdkey\b"),
    re.compile(r"(?i)\bvaultcmd\b"),
    re.compile(r"(?i)chrome://settings/passwords"),
    re.compile(r"(?i)edge://wallet"),
    re.compile(r"(?i)\\user data\\.*\\(?:login data|cookies)\b"),
)

_HIGH_RISK_CLICK_LABELS = re.compile(
    r"(?i)\b(send|submit|delete|remove permanently|buy now|purchase|place order|checkout|pay now|install|upload|download)\b"
)

_BROWSER_FORBIDDEN_SCHEMES = ("chrome://", "edge://", "about:", "chrome-extension://")


class PolicyEngine:
    """Enforces all input/output guardrails in code (never delegated to the LLM)."""

    def __init__(
        self,
        config: SpacewalkConfig | None = None,
        registry: ToolRegistry | None = None,
        redactor: Redactor | None = None,
    ) -> None:
        self.config = config or SpacewalkConfig()
        self.registry = registry or build_default_registry()
        self.redactor = redactor or Redactor()

    def evaluate(
        self,
        request: ToolCallRequest,
        *,
        kill_switch_active: bool = False,
        steps_taken: int = 0,
        session_spend_usd: float = 0.0,
        daily_spend_usd: float = 0.0,
        executed_action_ids: set[str] | None = None,
        active_model_capabilities: frozenset[Capability] | None = None,
    ) -> PolicyDecision:
        """Evaluate a tool call request against every guardrail in deterministic order."""
        redacted_args, secret_cats = self.redactor.redact_value(request.arguments)
        warnings: list[str] = []
        if secret_cats:
            warnings.append(f"Redacted sensitive values in arguments: {', '.join(secret_cats)}")

        # 1. Global kill switch
        if kill_switch_active:
            return PolicyDecision(
                verdict=Verdict.DENY,
                rule_id="KILL_SWITCH_ACTIVE",
                reason="Global kill switch is engaged; all tool execution is halted.",
                action_id=request.action_id,
                tool_name=request.tool_name,
                redacted_arguments=redacted_args,
                warnings=warnings,
            )

        # 2. Idempotency: never repeat an action that already ran
        if executed_action_ids and request.action_id in executed_action_ids:
            return PolicyDecision(
                verdict=Verdict.DENY,
                rule_id="DUPLICATE_ACTION_ID",
                reason=f"Action '{request.action_id}' has already executed and will not be repeated.",
                action_id=request.action_id,
                tool_name=request.tool_name,
                redacted_arguments=redacted_args,
                warnings=warnings,
            )

        # 3. Step limit & spending caps
        if steps_taken >= self.config.max_steps_per_task:
            return PolicyDecision(
                verdict=Verdict.DENY,
                rule_id="STEP_LIMIT_EXCEEDED",
                reason=f"Task step limit ({self.config.max_steps_per_task}) reached.",
                action_id=request.action_id,
                tool_name=request.tool_name,
                redacted_arguments=redacted_args,
                warnings=warnings,
            )

        projected_session = session_spend_usd + request.estimated_cost_usd
        if projected_session > self.config.spending_cap_session_usd:
            return PolicyDecision(
                verdict=Verdict.DENY,
                rule_id="SESSION_SPEND_CAP_EXCEEDED",
                reason=(
                    f"Projected session spend (${projected_session:.4f}) exceeds "
                    f"cap (${self.config.spending_cap_session_usd:.2f})."
                ),
                action_id=request.action_id,
                tool_name=request.tool_name,
                redacted_arguments=redacted_args,
                warnings=warnings,
            )

        projected_daily = daily_spend_usd + request.estimated_cost_usd
        if projected_daily > self.config.spending_cap_daily_usd:
            return PolicyDecision(
                verdict=Verdict.DENY,
                rule_id="DAILY_SPEND_CAP_EXCEEDED",
                reason=(
                    f"Projected daily spend (${projected_daily:.4f}) exceeds "
                    f"cap (${self.config.spending_cap_daily_usd:.2f})."
                ),
                action_id=request.action_id,
                tool_name=request.tool_name,
                redacted_arguments=redacted_args,
                warnings=warnings,
            )

        # 4. Registered tool + strict schema validation
        spec = self.registry.get(request.tool_name)
        if spec is None:
            return PolicyDecision(
                verdict=Verdict.DENY,
                rule_id="UNKNOWN_TOOL",
                reason=f"Tool '{request.tool_name}' is not registered.",
                action_id=request.action_id,
                tool_name=request.tool_name,
                redacted_arguments=redacted_args,
                warnings=warnings,
            )

        try:
            spec.args_schema.model_validate(request.arguments)
        except ValidationError as exc:
            return PolicyDecision(
                verdict=Verdict.DENY,
                rule_id="SCHEMA_VALIDATION_FAILED",
                reason=f"Arguments failed schema validation: {exc.errors()[0]['msg']}",
                action_id=request.action_id,
                tool_name=request.tool_name,
                redacted_arguments=redacted_args,
                warnings=warnings,
            )

        # 5. Model capability gating (for fallback models)
        if active_model_capabilities is not None:
            missing = spec.required_capabilities - active_model_capabilities
            if missing:
                missing_names = ", ".join(sorted(c.value for c in missing))
                return PolicyDecision(
                    verdict=Verdict.DENY,
                    rule_id="MISSING_MODEL_CAPABILITY",
                    reason=(
                        f"Active model lacks required capability ({missing_names}) "
                        f"for tool '{request.tool_name}'. Pausing task for user."
                    ),
                    action_id=request.action_id,
                    tool_name=request.tool_name,
                    redacted_arguments=redacted_args,
                    warnings=warnings,
                )

        # 6. Hard-forbidden tools
        if spec.risk_level == RiskLevel.FORBIDDEN:
            return PolicyDecision(
                verdict=Verdict.DENY,
                rule_id="FORBIDDEN_TOOL",
                reason=f"Tool '{request.tool_name}' is permanently forbidden by security policy.",
                action_id=request.action_id,
                tool_name=request.tool_name,
                redacted_arguments=redacted_args,
                warnings=warnings,
            )

        # 7. Hard-blocked target/content checks
        block_decision = self._check_hard_blocks(request, redacted_args, warnings)
        if block_decision is not None:
            return block_decision

        # 8. Site allowlist / blocklist & private capture checks
        site_decision = self._check_site_and_privacy(request, redacted_args, warnings)
        if site_decision is not None:
            return site_decision

        # 9. Confirmation gating (explicit tool category OR high-risk click label)
        needs_confirm = spec.requires_confirmation or spec.risk_level == RiskLevel.CONFIRM_REQUIRED
        confirm_reason = f"Tool '{request.tool_name}' ({spec.action_category}) requires user confirmation."

        if (
            not needs_confirm
            and request.tool_name in {"click", "desktop_click"}
            and request.target is not None
            and _HIGH_RISK_CLICK_LABELS.search(request.target.element_text or "")
        ):
            needs_confirm = True
            confirm_reason = (
                f"Target element '{request.target.element_text}' looks like a high-risk action "
                "and requires user confirmation."
            )

        if self.config.dry_run:
            return PolicyDecision(
                verdict=Verdict.DRY_RUN,
                rule_id="DRY_RUN_MODE",
                reason=f"Dry-run enabled; simulated '{request.tool_name}' without executing.",
                action_id=request.action_id,
                tool_name=request.tool_name,
                redacted_arguments=redacted_args,
                confirmation_prompt=(
                    self._format_confirmation(request, redacted_args) if needs_confirm else None
                ),
                warnings=warnings,
            )

        if needs_confirm:
            return PolicyDecision(
                verdict=Verdict.REQUIRE_CONFIRMATION,
                rule_id="CONFIRMATION_REQUIRED",
                reason=confirm_reason,
                action_id=request.action_id,
                tool_name=request.tool_name,
                redacted_arguments=redacted_args,
                confirmation_prompt=self._format_confirmation(request, redacted_args),
                warnings=warnings,
            )

        return PolicyDecision(
            verdict=Verdict.ALLOW,
            rule_id="ALLOWED",
            reason="Passed schema validation and policy checks.",
            action_id=request.action_id,
            tool_name=request.tool_name,
            redacted_arguments=redacted_args,
            warnings=warnings,
        )

    def _check_hard_blocks(
        self,
        request: ToolCallRequest,
        redacted_args: dict,
        warnings: list[str],
    ) -> PolicyDecision | None:
        target = request.target

        # Block typing into password fields
        if request.tool_name in {"type_text", "desktop_type"} and target is not None:
            if (
                target.is_password
                or target.element_type.lower() == "password"
                or target.element_role.lower() == "password"
            ):
                return PolicyDecision(
                    verdict=Verdict.DENY,
                    rule_id="BLOCKED_PASSWORD_FIELD",
                    reason="Typing into password fields is strictly blocked.",
                    action_id=request.action_id,
                    tool_name=request.tool_name,
                    redacted_arguments=redacted_args,
                    warnings=warnings,
                )

        # Block acting on elevated windows or security software windows
        if target is not None:
            if target.is_elevated:
                return PolicyDecision(
                    verdict=Verdict.DENY,
                    rule_id="BLOCKED_ELEVATION",
                    reason="Interacting with elevated/UAC processes is strictly blocked.",
                    action_id=request.action_id,
                    tool_name=request.tool_name,
                    redacted_arguments=redacted_args,
                    warnings=warnings,
                )
            app_and_title = f"{target.origin_or_app} {target.window_title}".lower()
            for sec_proc in self.config.security_processes:
                if sec_proc.lower() in app_and_title:
                    return PolicyDecision(
                        verdict=Verdict.DENY,
                        rule_id="BLOCKED_SECURITY_TAMPERING",
                        reason=f"Interacting with security software ('{sec_proc}') is blocked.",
                        action_id=request.action_id,
                        tool_name=request.tool_name,
                        redacted_arguments=redacted_args,
                        warnings=warnings,
                    )

        # Inspect shell commands for elevation, security tampering, or credential reading
        if request.tool_name == "run_shell":
            cmd = str(request.arguments.get("command", ""))
            for pattern in _ELEVATION_PATTERNS:
                if pattern.search(cmd):
                    return PolicyDecision(
                        verdict=Verdict.DENY,
                        rule_id="BLOCKED_ELEVATION",
                        reason="Privilege elevation commands are strictly blocked.",
                        action_id=request.action_id,
                        tool_name=request.tool_name,
                        redacted_arguments=redacted_args,
                        warnings=warnings,
                    )
            for pattern in _SECURITY_TAMPER_PATTERNS:
                if pattern.search(cmd):
                    return PolicyDecision(
                        verdict=Verdict.DENY,
                        rule_id="BLOCKED_SECURITY_TAMPERING",
                        reason="Disabling or modifying security software is strictly blocked.",
                        action_id=request.action_id,
                        tool_name=request.tool_name,
                        redacted_arguments=redacted_args,
                        warnings=warnings,
                    )
            for pattern in _CREDENTIAL_ACCESS_PATTERNS:
                if pattern.search(cmd):
                    return PolicyDecision(
                        verdict=Verdict.DENY,
                        rule_id="BLOCKED_CREDENTIAL_ACCESS",
                        reason="Accessing saved credentials or browser cookie stores is blocked.",
                        action_id=request.action_id,
                        tool_name=request.tool_name,
                        redacted_arguments=redacted_args,
                        warnings=warnings,
                    )

        return None

    def _check_site_and_privacy(
        self,
        request: ToolCallRequest,
        redacted_args: dict,
        warnings: list[str],
    ) -> PolicyDecision | None:
        url = str(request.arguments.get("url", "") or "")
        if not url and request.target and request.target.surface == "browser":
            url = request.target.origin_or_app

        # Browser-forbidden internal URLs
        url_lower = url.lower().strip()
        for scheme in _BROWSER_FORBIDDEN_SCHEMES:
            if url_lower.startswith(scheme):
                return PolicyDecision(
                    verdict=Verdict.DENY,
                    rule_id="BLOCKED_BROWSER_RESTRICTED_URL",
                    reason=f"Browsers forbid automation on internal URL scheme '{scheme}'.",
                    action_id=request.action_id,
                    tool_name=request.tool_name,
                    redacted_arguments=redacted_args,
                    warnings=warnings,
                )

        # Private capture blocklist for screenshots and page/tree reading
        if request.tool_name in {"screenshot", "read_page", "desktop_read_tree"}:
            app_name = request.target.origin_or_app if request.target else ""
            win_title = request.target.window_title if request.target else ""
            blocked, reason = is_capture_blocked(
                app_name=app_name,
                window_title=win_title,
                url=url,
                config=self.config,
            )
            if blocked:
                return PolicyDecision(
                    verdict=Verdict.DENY,
                    rule_id="BLOCKED_PRIVATE_CAPTURE",
                    reason=reason,
                    action_id=request.action_id,
                    tool_name=request.tool_name,
                    redacted_arguments=redacted_args,
                    warnings=warnings,
                )

        # Per-site blocklist / allowlist
        if url_lower:
            host = (urlparse(url_lower).hostname or "").lower()
            for blocked_site in self.config.site_blocklist:
                if blocked_site.lower() in host or blocked_site.lower() in url_lower:
                    return PolicyDecision(
                        verdict=Verdict.DENY,
                        rule_id="SITE_BLOCKLISTED",
                        reason=f"Site '{host or url}' is on the blocklist.",
                        action_id=request.action_id,
                        tool_name=request.tool_name,
                        redacted_arguments=redacted_args,
                        warnings=warnings,
                    )
            if self.config.site_allowlist:
                allowed = any(
                    a.lower() in host or a.lower() in url_lower
                    for a in self.config.site_allowlist
                )
                if not allowed:
                    return PolicyDecision(
                        verdict=Verdict.DENY,
                        rule_id="SITE_NOT_ALLOWLISTED",
                        reason=f"Site '{host or url}' is not in the configured allowlist.",
                        action_id=request.action_id,
                        tool_name=request.tool_name,
                        redacted_arguments=redacted_args,
                        warnings=warnings,
                    )

        return None

    def verify_target_still_matches(
        self,
        expected: TargetFingerprint,
        current: TargetFingerprint,
        *,
        bbox_tolerance_px: int = 24,
    ) -> tuple[bool, str]:
        """TOCTOU guard: verify the live target still matches the approved fingerprint."""
        if expected.surface != current.surface:
            return False, f"Surface changed: {expected.surface} -> {current.surface}"
        if expected.origin_or_app and expected.origin_or_app != current.origin_or_app:
            return (
                False,
                f"Origin/app changed: {expected.origin_or_app} -> {current.origin_or_app}",
            )
        if expected.tab_id is not None and expected.tab_id != current.tab_id:
            return False, f"Tab changed: {expected.tab_id} -> {current.tab_id}"
        if expected.window_handle is not None and expected.window_handle != current.window_handle:
            return False, f"Window handle changed: {expected.window_handle} -> {current.window_handle}"
        if expected.element_id and expected.element_id != current.element_id:
            return False, f"Element ID changed: {expected.element_id} -> {current.element_id}"
        if expected.element_role and expected.element_role != current.element_role:
            return False, f"Element role changed: {expected.element_role} -> {current.element_role}"
        if expected.element_text and expected.element_text != current.element_text:
            return False, f"Element text changed: '{expected.element_text}' -> '{current.element_text}'"
        if current.is_password and not expected.is_password:
            return False, "Target became a password field before execution."
        if current.is_elevated and not expected.is_elevated:
            return False, "Target became an elevated window before execution."

        if expected.bbox and current.bbox:
            dx = abs(expected.bbox.x - current.bbox.x)
            dy = abs(expected.bbox.y - current.bbox.y)
            if dx > bbox_tolerance_px or dy > bbox_tolerance_px:
                return (
                    False,
                    f"Target moved by ({dx}px, {dy}px), exceeding tolerance {bbox_tolerance_px}px.",
                )

        return True, "Target verified."

    def check_reply_for_leaks(self, reply_text: str) -> tuple[bool, str, list[str]]:
        """Scan an outbound model reply for leaked secrets before displaying/sending."""
        redacted, categories = self.redactor.redact_text(reply_text)
        return bool(categories), redacted, categories

    @staticmethod
    def _format_confirmation(request: ToolCallRequest, redacted_args: dict) -> str:
        target_desc = "unspecified target"
        if request.target:
            parts = [
                p
                for p in (
                    request.target.origin_or_app,
                    request.target.window_title,
                    request.target.element_text or request.target.element_id,
                )
                if p
            ]
            if parts:
                target_desc = " | ".join(parts)
        return (
            f"Confirm action '{request.tool_name}' on [{target_desc}] "
            f"with arguments {redacted_args}?"
        )
