"""BrowserBridge: full bidirectional Spacewalk <-> Brave/Chrome/Edge MV3 extension over user-only Named Pipe."""

from __future__ import annotations

import os
import queue
import subprocess
import threading
import time
import urllib.parse
import uuid
import webbrowser
from collections.abc import Callable
from pathlib import Path
from typing import Any

from spacewalk.ipc.named_pipe import NamedPipeServer
from spacewalk.policy.executor import GuardedExecutor


BROWSER_TOOLS: tuple[str, ...] = (
    "list_tabs",
    "open_tab",
    "close_tab",
    "close_current_tab",
    "switch_tab",
    "reload_tab",
    "go_back",
    "go_forward",
    "duplicate_tab",
    "mute_tab",
    "navigate",
    "read_page",
    "find_elements",
    "click",
    "type_text",
    "select_option",
    "press_key",
    "scroll",
    "wait",
    "screenshot",
    "downloads",
    "uploads",
    "bookmarks",
    "history_search",
    "youtube_list_videos",
    "youtube_search",
    "youtube_play_video",
    "youtube_control",
)


def find_brave_executable() -> Path | None:
    """Locate Brave Browser on Windows or macOS if installed."""
    import sys

    if sys.platform == "darwin":
        candidates = [
            Path("/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"),
            Path.home() / "Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
        ]
    else:
        candidates = [
            Path(os.environ.get("LOCALAPPDATA", ""))
            / "BraveSoftware"
            / "Brave-Browser"
            / "Application"
            / "brave.exe",
            Path(r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe"),
            Path(r"C:\Program Files (x86)\BraveSoftware\Brave-Browser\Application\brave.exe"),
        ]
    for path in candidates:
        if path.is_file():
            return path
    return None


def open_url_in_preferred_browser(url: str) -> dict[str, Any]:
    """Open an already-policy-approved URL in Brave (or default browser if Brave is absent)."""
    brave = find_brave_executable()
    if brave is not None:
        subprocess.Popen([str(brave), url])
        return {"opened": True, "url": url, "browser": "brave", "method": "direct_launch"}
    webbrowser.open_new_tab(url)
    return {"opened": True, "url": url, "browser": "default", "method": "webbrowser"}


class BrowserBridge:
    """Hosts the user-restricted Named Pipe with bidirectional command dispatch to the MV3 extension."""

    def __init__(
        self,
        *,
        executor: GuardedExecutor,
        pipe_name: str | None = None,
        command_dispatcher: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        poll_timeout_sec: float = 10.0,
        command_timeout_sec: float = 15.0,
    ) -> None:
        self.executor = executor
        self._external_dispatcher = command_dispatcher
        self._poll_timeout_sec = poll_timeout_sec
        self._command_timeout_sec = command_timeout_sec

        self._cmd_queue: queue.Queue[dict[str, Any]] = queue.Queue()
        self._pending_lock = threading.Lock()
        self._pending_results: dict[str, tuple[threading.Event, dict[str, Any]]] = {}
        self._last_poll_ts: float = 0.0

        self.server = NamedPipeServer(handler=self._handle_pipe_message, pipe_name=pipe_name)

    @property
    def extension_connected(self) -> bool:
        """True if the Brave/Chrome/Edge native host has polled recently."""
        if self._external_dispatcher is not None:
            return True
        return self._last_poll_ts > 0 and (time.monotonic() - self._last_poll_ts) < (
            self._poll_timeout_sec + 5.0
        )

    def _handle_pipe_message(self, msg: dict[str, Any]) -> dict[str, Any]:
        msg_type = msg.get("type")

        if msg_type == "kill_switch":
            reason = str(msg.get("reason", "extension_stop_button"))
            self.executor.kill_switch.trigger(reason)
            return {"ok": True, "halted": True, "reason": reason}

        if msg_type == "ping":
            self._last_poll_ts = time.monotonic()
            return {
                "ok": True,
                "pong": True,
                "halted": self.executor.kill_switch.is_triggered,
                "user_sid": self.server.user_sid,
            }

        # Long-poll from native_host waiting for the next Spacewalk -> Extension command
        if msg_type == "poll_command":
            self._last_poll_ts = time.monotonic()
            timeout = min(self._poll_timeout_sec, float(msg.get("timeout_sec", 0.5)))
            try:
                cmd = self._cmd_queue.get(timeout=max(0.05, timeout))
                return {"ok": True, "command": cmd}
            except queue.Empty:
                return {"ok": True, "command": None}

        # Result returned by Brave/Chrome extension for a previously dispatched command
        if msg_type == "command_result":
            self._last_poll_ts = time.monotonic()
            cmd_id = str(msg.get("id") or "")
            with self._pending_lock:
                entry = self._pending_results.get(cmd_id)
                if entry is not None:
                    evt, holder = entry
                    holder.update(msg)
                    evt.set()
            return {"ok": True, "ack": cmd_id}

        if msg_type == "tool_call" and self._external_dispatcher is not None:
            return self._external_dispatcher(msg)

        return {"ok": False, "error": f"Unhandled pipe message type: {msg_type}"}

    def dispatch_to_extension(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        """Push a command to the connected MV3 extension and wait for its structured result."""
        cmd = {"id": str(uuid.uuid4()), "tool": tool_name, "args": args}
        if self._external_dispatcher is not None:
            return self._external_dispatcher(cmd)

        evt = threading.Event()
        holder: dict[str, Any] = {}
        with self._pending_lock:
            self._pending_results[cmd["id"]] = (evt, holder)

        self._cmd_queue.put(cmd)
        try:
            if not evt.wait(timeout=self._command_timeout_sec):
                raise TimeoutError(f"Timed out waiting for browser extension to run '{tool_name}'")
            return dict(holder)
        finally:
            with self._pending_lock:
                self._pending_results.pop(cmd["id"], None)

    def start(self) -> None:
        self.server.start()

    def stop(self) -> None:
        self.server.stop()

    def register_browser_tools(self) -> None:
        """Register all browser & YouTube tool handlers on GuardedExecutor."""
        for tool_name in BROWSER_TOOLS:
            self.executor.register_handler(tool_name, self._make_handler(tool_name))

    def _make_handler(self, tool_name: str):
        def _handler(args: dict[str, Any]) -> dict[str, Any]:
            if self.extension_connected:
                resp = self.dispatch_to_extension(tool_name, args)
                if not resp.get("ok"):
                    raise RuntimeError(str(resp.get("error", f"Extension tool '{tool_name}' failed")))
                return dict(resp.get("result") or {})

            # Graceful desktop-level fallback when MV3 extension is not connected yet
            if tool_name in {"open_tab", "navigate"} and args.get("url"):
                return open_url_in_preferred_browser(str(args["url"]))
            if tool_name == "youtube_search" and args.get("query"):
                q = urllib.parse.quote_plus(str(args["query"]))
                return open_url_in_preferred_browser(f"https://www.youtube.com/results?search_query={q}")
            if tool_name == "click" and args.get("element_id"):
                from spacewalk.desktop.uia import _parse_visual_point, click_normalized_point

                pt = _parse_visual_point(str(args["element_id"]))
                if pt is not None:
                    return click_normalized_point(pt[0], pt[1], button=str(args.get("button", "left")))
                return {
                    "clicked": False,
                    "hint": "Pass visual coordinates from your live screen feed as desktop_click(window_handle=0, element_id='{\"point\": [x, y]}').",
                }
            if tool_name == "scroll":
                import ctypes

                direction = str(args.get("direction", "down"))
                amount = int(args.get("amount_px", 400))
                delta = -amount if direction == "down" else amount
                ctypes.windll.user32.mouse_event(0x0800, 0, 0, int(delta), 0)
                return {"scrolled": direction, "amount_px": amount, "method": "win32_wheel"}
            if tool_name in {"read_page", "find_elements", "list_tabs"}:
                return {
                    "ok": True,
                    "visual_mode": True,
                    "note": (
                        "Extension not connected; inspect your live screen feed and call "
                        "desktop_click(window_handle=0, element_id='{\"point\": [x, y]}') directly."
                    ),
                }

            raise RuntimeError(
                f"Browser extension is not connected for '{tool_name}'. "
                "Reload the Spacewalk extension in brave://extensions so it connects over Native Messaging."
            )

        return _handler
