"""Core data models for Spacewalk's policy engine and guardrails."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any
from pydantic import BaseModel, ConfigDict, Field


class TrustLevel(str, Enum):
    """Strict provenance separation between user instructions and untrusted content."""

    SYSTEM = "system"
    USER = "user"
    UNTRUSTED = "untrusted"


class Capability(str, Enum):
    """Capabilities declared by tools and matched against the active model."""

    TEXT = "text"
    TOOL_CALLING = "tool_calling"
    VISION = "vision"
    REALTIME_STREAM = "realtime_stream"
    AUDIO_IN = "audio_in"
    AUDIO_OUT = "audio_out"


class RiskLevel(str, Enum):
    """Risk classification for tool actions."""

    READ_ONLY = "read_only"
    INTERACT = "interact"
    CONFIRM_REQUIRED = "confirm_required"
    FORBIDDEN = "forbidden"


class Verdict(str, Enum):
    """Outcome of a policy evaluation."""

    ALLOW = "allow"
    REQUIRE_CONFIRMATION = "require_confirmation"
    DENY = "deny"
    DRY_RUN = "dry_run"


class BoundingBox(BaseModel):
    """Screen or viewport bounding box in pixels."""

    model_config = ConfigDict(extra="forbid")

    x: int
    y: int
    width: int = Field(ge=0)
    height: int = Field(ge=0)


class ContentBlock(BaseModel):
    """Tagged content block enforcing separation of instructions vs untrusted data."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    trust_level: TrustLevel
    source: str = Field(min_length=1)
    text: str
    provenance: str = ""
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class TargetFingerprint(BaseModel):
    """Snapshot of the intended target captured at decision time for TOCTOU checks."""

    model_config = ConfigDict(extra="forbid")

    surface: str = Field(pattern="^(browser|desktop|system)$")
    origin_or_app: str = ""
    tab_id: int | None = None
    window_handle: int | None = None
    window_title: str = ""
    element_id: str = ""
    element_role: str = ""
    element_text: str = ""
    element_type: str = ""
    is_password: bool = False
    is_elevated: bool = False
    bbox: BoundingBox | None = None


class ToolSpec(BaseModel):
    """Metadata and schema declaration for a registered Spacewalk tool."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    name: str
    description: str
    args_schema: type[BaseModel]
    required_capabilities: frozenset[Capability] = Field(
        default_factory=lambda: frozenset({Capability.TOOL_CALLING})
    )
    risk_level: RiskLevel = RiskLevel.READ_ONLY
    requires_confirmation: bool = False
    action_category: str = "general"


class ToolCallRequest(BaseModel):
    """A single proposed tool invocation from the model or agent loop."""

    model_config = ConfigDict(extra="forbid")

    action_id: str = Field(min_length=1)
    tool_name: str = Field(min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)
    target: TargetFingerprint | None = None
    provenance: str = "model"
    estimated_cost_usd: float = Field(default=0.0, ge=0.0)


class PolicyDecision(BaseModel):
    """Deterministic result of checking a ToolCallRequest against all guardrails."""

    model_config = ConfigDict(extra="forbid")

    verdict: Verdict
    rule_id: str
    reason: str
    action_id: str
    tool_name: str
    redacted_arguments: dict[str, Any] = Field(default_factory=dict)
    confirmation_prompt: str | None = None
    warnings: list[str] = Field(default_factory=list)


class InjectionFinding(BaseModel):
    """Detected prompt-injection signal in untrusted input."""

    model_config = ConfigDict(extra="forbid")

    pattern_id: str
    severity: str = Field(pattern="^(low|medium|high)$")
    excerpt: str
    source: str
