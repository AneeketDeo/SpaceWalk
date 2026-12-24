"""Configuration models for Spacewalk."""

from __future__ import annotations

from pathlib import Path
from pydantic import BaseModel, ConfigDict, Field


DEFAULT_PRIVATE_APPS: tuple[str, ...] = (
    "1password",
    "keepass",
    "keepassxc",
    "bitwarden",
    "lastpass",
    "dashlane",
    "windows security",
    "sechealthui",
    "credential manager",
    "cmdkey",
    "authy",
    "keychain access",
    "passwords",
)

DEFAULT_PRIVATE_SITES: tuple[str, ...] = (
    "chrome://",
    "edge://",
    "about:",
    "chrome-extension://",
    "accounts.google.com",
    "login.microsoftonline.com",
    "vault.bitwarden.com",
    "my.1password.com",
)

DEFAULT_FORBIDDEN_SECURITY_PROCESSES: tuple[str, ...] = (
    "msmpeng.exe",
    "securityhealthsystray.exe",
    "sechealthui.exe",
    "windowsdefender",
    "mpcmdrun.exe",
    "wf.msc",
)


class SpacewalkConfig(BaseModel):
    """Runtime configuration for Spacewalk guardrails and limits."""

    model_config = ConfigDict(extra="forbid")

    spending_cap_session_usd: float = Field(default=5.00, gt=0.0)
    spending_cap_daily_usd: float = Field(default=20.00, gt=0.0)
    max_steps_per_task: int = Field(default=200, ge=1, le=2000)
    max_consecutive_failures: int = Field(default=2, ge=1, le=10)
    dry_run: bool = False
    kill_switch_hotkey: str = "Ctrl+Alt+Shift+K"

    private_apps: list[str] = Field(default_factory=lambda: list(DEFAULT_PRIVATE_APPS))
    private_sites: list[str] = Field(default_factory=lambda: list(DEFAULT_PRIVATE_SITES))
    site_allowlist: list[str] = Field(default_factory=list)
    site_blocklist: list[str] = Field(default_factory=list)
    security_processes: list[str] = Field(
        default_factory=lambda: list(DEFAULT_FORBIDDEN_SECURITY_PROCESSES)
    )

    audit_log_path: Path = Field(default=Path("audit/spacewalk_audit.jsonl"))
