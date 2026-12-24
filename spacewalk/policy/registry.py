"""Tool registry with strict Pydantic argument schemas and capability declarations."""

from __future__ import annotations

from typing import Literal
from pydantic import BaseModel, ConfigDict, Field

from spacewalk.policy.models import Capability, RiskLevel, ToolSpec


# --- Strict argument schemas (extra="forbid" rejects injected/unknown fields) ---


class EmptyArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")


class TabIdArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tab_id: int = Field(ge=0)


class OpenTabArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(min_length=1, max_length=4096)


class NavigateArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tab_id: int = Field(ge=0)
    url: str = Field(min_length=1, max_length=4096)


class ReadPageArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tab_id: int = Field(ge=0)
    max_chars: int = Field(default=12000, ge=100, le=50000)


class FindElementsArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tab_id: int = Field(ge=0)
    query: str = Field(min_length=1, max_length=500)
    role: str | None = None


class ClickArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tab_id: int | None = Field(default=None, ge=0)
    element_id: str = Field(min_length=1, max_length=256)
    button: Literal["left", "right", "double"] = "left"


class TypeTextArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tab_id: int | None = Field(default=None, ge=0)
    element_id: str = Field(min_length=1, max_length=256)
    text: str = Field(max_length=10000)
    clear_first: bool = False
    press_enter: bool = False


class SelectOptionArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tab_id: int = Field(ge=0)
    element_id: str = Field(min_length=1, max_length=256)
    value: str = Field(max_length=1000)


class ScrollArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tab_id: int = Field(ge=0)
    direction: Literal["up", "down", "left", "right"] = "down"
    amount_px: int = Field(default=400, ge=1, le=5000)


class WaitArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    seconds: float = Field(ge=0.1, le=30.0)
    reason: str = Field(default="", max_length=256)


class ScreenshotArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tab_id: int | None = Field(default=None, ge=0)
    monitor_index: int | None = Field(default=None, ge=0, le=16)
    reason: str = Field(min_length=1, max_length=256)


class DownloadArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(min_length=1, max_length=4096)
    filename: str | None = Field(default=None, max_length=255)


class UploadArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tab_id: int = Field(ge=0)
    element_id: str = Field(min_length=1, max_length=256)
    file_path: str = Field(min_length=1, max_length=1024)


class BookmarksArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str = Field(default="", max_length=256)


class HistorySearchArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str = Field(default="", max_length=256)
    max_results: int = Field(default=20, ge=1, le=100)


class DesktopFocusWindowArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    window_handle: int


class DesktopHotkeyArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    keys: list[str] = Field(min_length=1, max_length=4)


class DesktopReadTreeArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    window_handle: int | None = None
    max_depth: int = Field(default=4, ge=1, le=10)


class DesktopClickArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    window_handle: int
    element_id: str = Field(min_length=1, max_length=256)
    button: Literal["left", "right", "double"] = "left"


class DesktopTypeArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    window_handle: int
    element_id: str = Field(min_length=1, max_length=256)
    text: str = Field(max_length=10000)


class ConfirmActionArgs(BaseModel):
    """Generic schema for high-risk actions (send, submit, delete, purchase, install)."""

    model_config = ConfigDict(extra="forbid")
    target_description: str = Field(min_length=1, max_length=512)
    payload_summary: str = Field(default="", max_length=1000)


class PressKeyArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tab_id: int | None = Field(default=None, ge=0)
    key: str = Field(min_length=1, max_length=32)


class RecallMemoryArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str = Field(min_length=1, max_length=300)
    tool_name: str = Field(default="", max_length=64)
    limit: int = Field(default=5, ge=1, le=20)


class SaveLearnedFixArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    problem: str = Field(min_length=3, max_length=300)
    fix_instruction: str = Field(min_length=3, max_length=600)
    tool_name: str = Field(default="", max_length=64)
    tags: list[str] = Field(default_factory=list)


class GetRecentLogsArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    max_lines: int = Field(default=30, ge=5, le=200)


class MuteVoiceArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(default="user_watching_media", max_length=256)


class YoutubeSearchArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str = Field(min_length=1, max_length=300)
    tab_id: int | None = Field(default=None, ge=0)


class YoutubeListVideosArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tab_id: int | None = Field(default=None, ge=0)
    max_results: int = Field(default=12, ge=1, le=30)


class YoutubePlayVideoArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    index: int | None = Field(default=None, ge=1, le=50)
    title_query: str | None = Field(default=None, max_length=200)
    tab_id: int | None = Field(default=None, ge=0)


class YoutubeControlArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: Literal["play_pause", "mute", "next", "fullscreen", "seek_forward", "seek_backward"]
    tab_id: int | None = Field(default=None, ge=0)


class PendingActionIdArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action_id: str = Field(min_length=1, max_length=128)


class RunShellArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    command: str = Field(min_length=1, max_length=2000)
    working_dir: str | None = Field(default=None, max_length=1024)


class ToolRegistry:
    """Central registry of all Spacewalk tools, schemas, and capability declarations."""

    def __init__(self) -> None:
        self._specs: dict[str, ToolSpec] = {}

    def register(self, spec: ToolSpec) -> None:
        self._specs[spec.name] = spec

    def get(self, name: str) -> ToolSpec | None:
        return self._specs.get(name)

    def list_tools(self) -> list[ToolSpec]:
        return list(self._specs.values())

    def missing_capabilities(
        self, tool_name: str, model_capabilities: frozenset[Capability]
    ) -> frozenset[Capability]:
        spec = self.get(tool_name)
        if spec is None:
            return frozenset()
        return spec.required_capabilities - model_capabilities


def build_default_registry() -> ToolRegistry:
    """Build the default Spacewalk tool registry with strict schemas and policies."""
    reg = ToolRegistry()
    tc = frozenset({Capability.TOOL_CALLING})
    tc_vis = frozenset({Capability.TOOL_CALLING, Capability.VISION})

    specs = [
        # Browser read / navigation / interaction
        ToolSpec(
            name="list_tabs",
            description="List open browser tabs",
            args_schema=EmptyArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.READ_ONLY,
            action_category="browser_read",
        ),
        ToolSpec(
            name="open_tab",
            description="Open a new browser tab",
            args_schema=OpenTabArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.INTERACT,
            action_category="browser_nav",
        ),
        ToolSpec(
            name="close_tab",
            description="Close a browser tab",
            args_schema=TabIdArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.INTERACT,
            action_category="browser_nav",
        ),
        ToolSpec(
            name="switch_tab",
            description="Switch active browser tab",
            args_schema=TabIdArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.INTERACT,
            action_category="browser_nav",
        ),
        ToolSpec(
            name="navigate",
            description="Navigate a tab to a URL",
            args_schema=NavigateArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.INTERACT,
            action_category="browser_nav",
        ),
        ToolSpec(
            name="read_page",
            description="Read structured DOM/accessibility content from a tab",
            args_schema=ReadPageArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.READ_ONLY,
            action_category="browser_read",
        ),
        ToolSpec(
            name="find_elements",
            description="Find interactive elements in a tab by query/role",
            args_schema=FindElementsArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.READ_ONLY,
            action_category="browser_read",
        ),
        ToolSpec(
            name="click",
            description="Click an element in a browser tab",
            args_schema=ClickArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.INTERACT,
            action_category="browser_interact",
        ),
        ToolSpec(
            name="type_text",
            description="Type text into a non-password input element",
            args_schema=TypeTextArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.INTERACT,
            action_category="browser_interact",
        ),
        ToolSpec(
            name="select_option",
            description="Select an option in a dropdown element",
            args_schema=SelectOptionArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.INTERACT,
            action_category="browser_interact",
        ),
        ToolSpec(
            name="scroll",
            description="Scroll a browser tab",
            args_schema=ScrollArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.READ_ONLY,
            action_category="browser_read",
        ),
        ToolSpec(
            name="wait",
            description="Wait for a short duration",
            args_schema=WaitArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.READ_ONLY,
            action_category="general",
        ),
        ToolSpec(
            name="screenshot",
            description="Capture a redacted screenshot when DOM/UIA perception fails",
            args_schema=ScreenshotArgs,
            required_capabilities=tc_vis,
            risk_level=RiskLevel.READ_ONLY,
            action_category="vision",
        ),
        ToolSpec(
            name="bookmarks",
            description="Search browser bookmarks",
            args_schema=BookmarksArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.READ_ONLY,
            action_category="browser_read",
        ),
        # Confirm-gated browser tools
        ToolSpec(
            name="downloads",
            description="Initiate a file download",
            args_schema=DownloadArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.CONFIRM_REQUIRED,
            requires_confirmation=True,
            action_category="download",
        ),
        ToolSpec(
            name="uploads",
            description="Upload a local file to a web page",
            args_schema=UploadArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.CONFIRM_REQUIRED,
            requires_confirmation=True,
            action_category="upload",
        ),
        ToolSpec(
            name="history_search",
            description="Search browser history",
            args_schema=HistorySearchArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.CONFIRM_REQUIRED,
            requires_confirmation=True,
            action_category="history",
        ),
        # Desktop tools
        ToolSpec(
            name="desktop_list_windows",
            description="List top-level Windows desktop windows",
            args_schema=EmptyArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.READ_ONLY,
            action_category="desktop_read",
        ),
        ToolSpec(
            name="desktop_focus_window",
            description="Restore and bring a background Windows application window (e.g. WhatsApp, Brave) to the foreground",
            args_schema=DesktopFocusWindowArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.INTERACT,
            action_category="desktop_interact",
        ),
        ToolSpec(
            name="desktop_press_hotkey",
            description="Press a keyboard shortcut on the focused Windows app (e.g. ['ctrl', 'f'], ['enter'], ['ctrl', 'v'])",
            args_schema=DesktopHotkeyArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.INTERACT,
            action_category="desktop_interact",
        ),
        ToolSpec(
            name="desktop_read_tree",
            description="Read Windows UI Automation control tree",
            args_schema=DesktopReadTreeArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.READ_ONLY,
            action_category="desktop_read",
        ),
        ToolSpec(
            name="desktop_click",
            description="Click a Windows UI Automation control",
            args_schema=DesktopClickArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.INTERACT,
            action_category="desktop_interact",
        ),
        ToolSpec(
            name="desktop_type",
            description="Type text into a non-password Windows control",
            args_schema=DesktopTypeArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.INTERACT,
            action_category="desktop_interact",
        ),
        # High-risk confirm-gated actions
        ToolSpec(
            name="send_message",
            description="Send an email, chat, or external message",
            args_schema=ConfirmActionArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.CONFIRM_REQUIRED,
            requires_confirmation=True,
            action_category="send",
        ),
        ToolSpec(
            name="submit_form",
            description="Submit a form with side effects",
            args_schema=ConfirmActionArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.CONFIRM_REQUIRED,
            requires_confirmation=True,
            action_category="submit",
        ),
        ToolSpec(
            name="delete_item",
            description="Delete a file, record, or resource",
            args_schema=ConfirmActionArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.CONFIRM_REQUIRED,
            requires_confirmation=True,
            action_category="delete",
        ),
        ToolSpec(
            name="purchase",
            description="Complete a financial purchase or checkout",
            args_schema=ConfirmActionArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.CONFIRM_REQUIRED,
            requires_confirmation=True,
            action_category="purchase",
        ),
        ToolSpec(
            name="install_software",
            description="Install software or packages",
            args_schema=ConfirmActionArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.CONFIRM_REQUIRED,
            requires_confirmation=True,
            action_category="install",
        ),
        ToolSpec(
            name="run_shell",
            description="Execute a shell command",
            args_schema=RunShellArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.CONFIRM_REQUIRED,
            requires_confirmation=True,
            action_category="shell",
        ),
        ToolSpec(
            name="close_current_tab",
            description="Automatically close the currently active browser tab without hunting for a close button",
            args_schema=EmptyArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.INTERACT,
            action_category="browser_nav",
        ),
        ToolSpec(
            name="reload_tab",
            description="Reload the active or specified browser tab",
            args_schema=TabIdArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.INTERACT,
            action_category="browser_nav",
        ),
        ToolSpec(
            name="go_back",
            description="Navigate back in the active or specified browser tab",
            args_schema=TabIdArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.INTERACT,
            action_category="browser_nav",
        ),
        ToolSpec(
            name="go_forward",
            description="Navigate forward in the active or specified browser tab",
            args_schema=TabIdArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.INTERACT,
            action_category="browser_nav",
        ),
        ToolSpec(
            name="duplicate_tab",
            description="Duplicate the specified browser tab",
            args_schema=TabIdArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.INTERACT,
            action_category="browser_nav",
        ),
        ToolSpec(
            name="mute_tab",
            description="Toggle mute on the specified browser tab",
            args_schema=TabIdArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.INTERACT,
            action_category="browser_nav",
        ),
        ToolSpec(
            name="press_key",
            description="Send a keyboard key (Enter, Space, Escape, ArrowDown, etc.) to the active page",
            args_schema=PressKeyArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.INTERACT,
            action_category="browser_interact",
        ),
        ToolSpec(
            name="youtube_list_videos",
            description="List numbered real videos (excluding ads and Shorts) currently visible on the YouTube tab",
            args_schema=YoutubeListVideosArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.READ_ONLY,
            action_category="browser_read",
        ),
        ToolSpec(
            name="youtube_search",
            description="Search YouTube in Brave/Chrome",
            args_schema=YoutubeSearchArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.INTERACT,
            action_category="browser_interact",
        ),
        ToolSpec(
            name="youtube_play_video",
            description="Play a real YouTube video (excluding ads/Shorts) by 1-based index OR title_query via DOM",
            args_schema=YoutubePlayVideoArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.INTERACT,
            action_category="browser_interact",
        ),
        ToolSpec(
            name="youtube_control",
            description="Control YouTube playback (play_pause, mute, next, fullscreen, seek_forward, seek_backward)",
            args_schema=YoutubeControlArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.INTERACT,
            action_category="browser_interact",
        ),
        ToolSpec(
            name="recall_memory",
            description="Search Spacewalk's Long-Term and Short-Term memory for previously learned fixes and playbooks",
            args_schema=RecallMemoryArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.READ_ONLY,
            action_category="memory",
        ),
        ToolSpec(
            name="save_learned_fix",
            description="Persist a user-instructed fix into Long-Term Memory so Spacewalk never repeats the same mistake",
            args_schema=SaveLearnedFixArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.INTERACT,
            action_category="memory",
        ),
        ToolSpec(
            name="get_recent_logs",
            description="Read recent redacted runtime logs to diagnose errors cleanly",
            args_schema=GetRecentLogsArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.READ_ONLY,
            action_category="diagnostics",
        ),
        ToolSpec(
            name="mute_voice",
            description="Turn Spacewalk voice mode OFF (e.g., once a confirmed YouTube video starts playing so Spacewalk does not listen to the video)",
            args_schema=MuteVoiceArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.READ_ONLY,
            action_category="voice",
        ),
        ToolSpec(
            name="confirm_pending_action",
            description="Execute a previously queued pending action after the user explicitly says yes/approve aloud",
            args_schema=PendingActionIdArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.INTERACT,
            action_category="confirmation",
        ),
        ToolSpec(
            name="cancel_pending_action",
            description="Cancel a previously queued pending action after the user says no/cancel",
            args_schema=PendingActionIdArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.READ_ONLY,
            action_category="confirmation",
        ),
        # Hard-forbidden tools (always denied by policy)
        ToolSpec(
            name="read_cookies",
            description="Read browser cookies (forbidden)",
            args_schema=EmptyArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.FORBIDDEN,
            action_category="credentials",
        ),
        ToolSpec(
            name="read_saved_credentials",
            description="Read saved passwords or credentials (forbidden)",
            args_schema=EmptyArgs,
            required_capabilities=tc,
            risk_level=RiskLevel.FORBIDDEN,
            action_category="credentials",
        ),
    ]

    for spec in specs:
        reg.register(spec)
    return reg
