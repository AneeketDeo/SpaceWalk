"""Windows UI Automation (UIA) desktop perception and guarded action tools."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import json
import sys
import time
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from spacewalk.config import SpacewalkConfig
from spacewalk.desktop.display import enable_per_monitor_dpi_awareness, list_monitors
from spacewalk.policy.executor import GuardedExecutor
from spacewalk.policy.models import BoundingBox, TargetFingerprint
from spacewalk.policy.redaction import is_capture_blocked


_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_TOKEN_QUERY = 0x0008
_TOKEN_ELEVATION = 20


class _TOKEN_ELEVATION_STRUCT(ctypes.Structure):
    _fields_ = [("TokenIsElevated", wintypes.DWORD)]


class WindowInfo(BaseModel):
    """Summary of a top-level Windows desktop window."""

    model_config = ConfigDict(extra="forbid")

    window_handle: int
    title: str
    process_id: int
    app_name: str
    is_elevated: bool = False
    is_private: bool = False
    bbox: BoundingBox | None = None


class UIElementNode(BaseModel):
    """Structured UI Automation element node."""

    model_config = ConfigDict(extra="forbid")

    element_id: str
    automation_id: str = ""
    name: str = ""
    control_type: str = ""
    is_password: bool = False
    is_enabled: bool = True
    value: str = ""
    bbox: BoundingBox | None = None
    children: list[UIElementNode] = Field(default_factory=list)


def get_process_info(pid: int) -> tuple[str, bool]:
    """Return (executable_basename, is_elevated) for a Windows process ID."""
    if sys.platform != "win32" or pid <= 0:
        return "", False

    kernel32 = ctypes.windll.kernel32
    advapi32 = ctypes.windll.advapi32

    hproc = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not hproc:
        # Access denied on OpenProcess frequently indicates an elevated/protected process
        return "", True

    app_name = ""
    is_elevated = False
    try:
        buf = ctypes.create_unicode_buffer(512)
        size = wintypes.DWORD(len(buf))
        if kernel32.QueryFullProcessImageNameW(hproc, 0, buf, ctypes.byref(size)):
            full = buf.value
            app_name = full.rsplit("\\", 1)[-1] if "\\" in full else full

        htoken = wintypes.HANDLE()
        if advapi32.OpenProcessToken(hproc, _TOKEN_QUERY, ctypes.byref(htoken)):
            try:
                elev = _TOKEN_ELEVATION_STRUCT()
                ret_len = wintypes.DWORD(0)
                ok = advapi32.GetTokenInformation(
                    htoken,
                    _TOKEN_ELEVATION,
                    ctypes.byref(elev),
                    ctypes.sizeof(elev),
                    ctypes.byref(ret_len),
                )
                if ok:
                    is_elevated = bool(elev.TokenIsElevated)
            finally:
                kernel32.CloseHandle(htoken)
        else:
            is_elevated = True
    finally:
        kernel32.CloseHandle(hproc)

    return app_name, is_elevated


def _parse_visual_point(element_id: str) -> tuple[int, int] | None:
    """Parse visual-grounding coordinates like '{\"point\":[x,y]}', 'x=60, y=70', or '[60, 70]'."""
    import re

    raw = element_id.strip()
    if raw.startswith("{"):
        try:
            obj = json.loads(raw)
            pt = obj.get("point")
            if isinstance(pt, (list, tuple)) and len(pt) == 2:
                return int(pt[0]), int(pt[1])
        except Exception:
            pass
    m = re.search(r"(?i)x\s*[:=]\s*(\d+)\s*[, ]\s*y\s*[:=]\s*(\d+)", raw)
    if m:
        return int(m.group(1)), int(m.group(2))
    m2 = re.fullmatch(r"[\[(]\s*(\d+)\s*,\s*(\d+)\s*[\])]", raw)
    if m2:
        return int(m2.group(1)), int(m2.group(2))
    return None


def click_physical_point(x: int, y: int, button: str = "left") -> dict[str, Any]:
    """Perform a DPI-aware physical-pixel Win32 mouse click at (x, y)."""
    user32 = ctypes.windll.user32
    user32.SetCursorPos(int(x), int(y))
    time.sleep(0.02)
    if button == "right":
        down, up = 0x0008, 0x0010
    else:
        down, up = 0x0002, 0x0004

    clicks = 2 if button == "double" else 1
    for _ in range(clicks):
        user32.mouse_event(down, 0, 0, 0, 0)
        time.sleep(0.015)
        user32.mouse_event(up, 0, 0, 0, 0)
        if clicks == 2:
            time.sleep(0.04)
    return {"clicked_point": [int(x), int(y)], "button": button, "method": "win32_visual_click"}


def click_normalized_point(norm_x: int, norm_y: int, button: str = "left") -> dict[str, Any]:
    """Map 0..1000 [x, y] visual grounding coordinates (x=left->right, y=top->bottom) to primary display physical pixels."""
    monitors = list_monitors()
    mon = next((m for m in monitors if m.is_primary), monitors[0]) if monitors else None
    if mon is None:
        raise RuntimeError("No display available for visual click.")
    px = mon.left + int(round((max(0, min(1000, norm_x)) / 1000.0) * mon.width))
    py = mon.top + int(round((max(0, min(1000, norm_y)) / 1000.0) * mon.height))
    return click_physical_point(px, py, button=button)


class DesktopTools:
    """Windows UI Automation perception and action engine."""

    def __init__(self, config: SpacewalkConfig | None = None) -> None:
        self.config = config or SpacewalkConfig()
        enable_per_monitor_dpi_awareness()
        self._element_cache: dict[tuple[int, str], Any] = {}

    @staticmethod
    def _import_uia():
        import uiautomation as auto  # type: ignore[import-untyped]

        return auto

    def list_windows(self) -> list[WindowInfo]:
        """List visible top-level windows with elevation and private-app flags."""
        if sys.platform != "win32":
            return []

        user32 = ctypes.windll.user32
        windows: list[WindowInfo] = []

        WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

        def _enum_cb(hwnd: int, _lparam: int) -> bool:
            if not user32.IsWindowVisible(hwnd):
                return True
            length = user32.GetWindowTextLengthW(hwnd)
            if length <= 0:
                return True
            title_buf = ctypes.create_unicode_buffer(length + 1)
            user32.GetWindowTextW(hwnd, title_buf, length + 1)
            title = title_buf.value.strip()
            if not title:
                return True

            pid = wintypes.DWORD(0)
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            app_name, is_elevated = get_process_info(int(pid.value))

            rect = wintypes.RECT()
            bbox = None
            if user32.GetWindowRect(hwnd, ctypes.byref(rect)):
                w = max(0, rect.right - rect.left)
                h = max(0, rect.bottom - rect.top)
                if w > 0 and h > 0:
                    bbox = BoundingBox(x=rect.left, y=rect.top, width=w, height=h)

            is_priv, _ = is_capture_blocked(
                app_name=app_name, window_title=title, config=self.config
            )
            windows.append(
                WindowInfo(
                    window_handle=int(hwnd),
                    title=title,
                    process_id=int(pid.value),
                    app_name=app_name,
                    is_elevated=is_elevated,
                    is_private=is_priv,
                    bbox=bbox,
                )
            )
            return True

        user32.EnumWindows(WNDENUMPROC(_enum_cb), 0)
        return windows

    def read_tree(
        self,
        *,
        window_handle: int | None = None,
        max_depth: int = 4,
    ) -> dict[str, Any]:
        """Read the Windows UI Automation control tree for a window (blocks private/elevated)."""
        auto = self._import_uia()
        with auto.UIAutomationInitializerInThread(debug=False):
            if window_handle is None:
                ctrl = auto.GetForegroundControl()
                window_handle = int(ctrl.NativeWindowHandle or 0)
            else:
                ctrl = auto.ControlFromHandle(window_handle)

            if ctrl is None:
                raise LookupError(f"Window handle {window_handle} not found.")

            pid = int(getattr(ctrl, "ProcessId", 0) or 0)
            app_name, is_elevated = get_process_info(pid)
            title = str(getattr(ctrl, "Name", "") or "")

            if is_elevated:
                raise PermissionError("Reading elevated/UAC windows is blocked.")
            is_priv, reason = is_capture_blocked(
                app_name=app_name, window_title=title, config=self.config
            )
            if is_priv:
                raise PermissionError(reason)

            # Clear cached elements for this window before rebuilding
            self._element_cache = {
                k: v for k, v in self._element_cache.items() if k[0] != window_handle
            }
            counter = [0]

            def _walk(node: Any, depth: int) -> UIElementNode:
                counter[0] += 1
                auto_id = str(getattr(node, "AutomationId", "") or "")
                elem_id = auto_id if auto_id else f"uia-{counter[0]}"
                is_pwd = bool(getattr(node, "IsPassword", False))
                rect = getattr(node, "BoundingRectangle", None)
                bbox = None
                if rect is not None:
                    w = max(0, int(rect.right - rect.left))
                    h = max(0, int(rect.bottom - rect.top))
                    bbox = BoundingBox(x=int(rect.left), y=int(rect.top), width=w, height=h)

                val = ""
                if not is_pwd:
                    try:
                        vp = node.GetValuePattern()
                        if vp is not None:
                            val = str(vp.Value or "")[:500]
                    except Exception:
                        val = ""

                self._element_cache[(window_handle, elem_id)] = {
                    "automation_id": auto_id,
                    "name": str(getattr(node, "Name", "") or ""),
                    "control_type": str(getattr(node, "ControlTypeName", "") or ""),
                    "is_password": is_pwd,
                    "bbox": bbox,
                }

                children: list[UIElementNode] = []
                if depth < max_depth:
                    try:
                        for child in node.GetChildren():
                            children.append(_walk(child, depth + 1))
                    except Exception:
                        pass

                return UIElementNode(
                    element_id=elem_id,
                    automation_id=auto_id,
                    name=str(getattr(node, "Name", "") or ""),
                    control_type=str(getattr(node, "ControlTypeName", "") or ""),
                    is_password=is_pwd,
                    is_enabled=bool(getattr(node, "IsEnabled", True)),
                    value="[REDACTED:password_field]" if is_pwd else val,
                    bbox=bbox,
                    children=children,
                )

            tree = _walk(ctrl, 0)
            return {
                "window_handle": window_handle,
                "app_name": app_name,
                "title": title,
                "tree": tree.model_dump(),
            }

    def get_target_fingerprint(
        self, window_handle: int, element_id: str
    ) -> TargetFingerprint:
        """Fetch live TargetFingerprint for a desktop control (used for policy & TOCTOU)."""
        auto = self._import_uia()
        with auto.UIAutomationInitializerInThread(debug=False):
            win = auto.ControlFromHandle(window_handle)
            if win is None:
                raise LookupError(f"Window handle {window_handle} not found.")
            pid = int(getattr(win, "ProcessId", 0) or 0)
            app_name, is_elevated = get_process_info(pid)
            title = str(getattr(win, "Name", "") or "")

            ctrl = self._locate_control(win, window_handle, element_id)
            if ctrl is None:
                raise LookupError(f"Element '{element_id}' not found in window {window_handle}.")

            rect = getattr(ctrl, "BoundingRectangle", None)
            bbox = None
            if rect is not None:
                bbox = BoundingBox(
                    x=int(rect.left),
                    y=int(rect.top),
                    width=max(0, int(rect.right - rect.left)),
                    height=max(0, int(rect.bottom - rect.top)),
                )
            is_pwd = bool(getattr(ctrl, "IsPassword", False))
            role = str(getattr(ctrl, "ControlTypeName", "") or "")
            return TargetFingerprint(
                surface="desktop",
                origin_or_app=app_name,
                window_handle=window_handle,
                window_title=title,
                element_id=element_id,
                element_role=role,
                element_text=str(getattr(ctrl, "Name", "") or ""),
                element_type="password" if is_pwd else role.lower(),
                is_password=is_pwd,
                is_elevated=is_elevated,
                bbox=bbox,
            )

    def focus_window(self, window_handle: int) -> dict[str, Any]:
        """Restore (if minimized) and bring a background Windows window to the foreground."""
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        hwnd = int(window_handle)
        if not user32.IsWindow(hwnd):
            raise LookupError(f"Window handle {hwnd} does not exist.")

        # Restore if minimized (SW_RESTORE = 9)
        if user32.IsIconic(hwnd):
            user32.ShowWindow(hwnd, 9)
        else:
            user32.ShowWindow(hwnd, 5)  # SW_SHOW

        # Attach thread input briefly so Windows allows SetForegroundWindow reliably
        fg = user32.GetForegroundWindow()
        fg_tid = user32.GetWindowThreadProcessId(fg, None) if fg else 0
        cur_tid = kernel32.GetCurrentThreadId()
        attached = False
        if fg_tid and fg_tid != cur_tid:
            attached = bool(user32.AttachThreadInput(cur_tid, fg_tid, True))
        try:
            user32.BringWindowToTop(hwnd)
            ok = bool(user32.SetForegroundWindow(hwnd))
        finally:
            if attached:
                user32.AttachThreadInput(cur_tid, fg_tid, False)
        time.sleep(0.15)
        return {"focused": ok, "window_handle": hwnd}

    def press_hotkey(self, keys: list[str]) -> dict[str, Any]:
        """Send a key or key chord (e.g. ['ctrl', 'v'], ['enter']) to the foreground window."""
        vk_map: dict[str, int] = {
            "ctrl": 0x11,
            "control": 0x11,
            "alt": 0x12,
            "shift": 0x10,
            "win": 0x5B,
            "enter": 0x0D,
            "return": 0x0D,
            "tab": 0x09,
            "esc": 0x1B,
            "escape": 0x1B,
            "space": 0x20,
            "backspace": 0x08,
            "delete": 0x2E,
            "up": 0x26,
            "down": 0x28,
            "left": 0x25,
            "right": 0x27,
        }
        vks: list[int] = []
        for k in keys:
            kl = k.strip().lower()
            if kl in vk_map:
                vks.append(vk_map[kl])
            elif len(kl) == 1 and kl.isalnum():
                vks.append(ord(kl.upper()))
            else:
                raise ValueError(f"Unsupported key '{k}'")

        user32 = ctypes.windll.user32
        for vk in vks:
            user32.keybd_event(vk, 0, 0, 0)
            time.sleep(0.015)
        for vk in reversed(vks):
            user32.keybd_event(vk, 0, 0x0002, 0)  # KEYEVENTF_KEYUP
            time.sleep(0.015)
        return {"pressed": keys}

    def click(self, window_handle: int, element_id: str, button: str = "left") -> dict[str, Any]:
        """Invoke or click a Windows UI Automation control (or Gemini visual-grounding point)."""
        # Support Gemini's native visual grounding format {"point": [y, x]}
        pt = _parse_visual_point(element_id)
        if pt is not None:
            return click_normalized_point(pt[0], pt[1], button=button)

        auto = self._import_uia()
        with auto.UIAutomationInitializerInThread(debug=False):
            win = auto.ControlFromHandle(window_handle)
            if win is None:
                raise LookupError(f"Window handle {window_handle} not found.")
            if element_id == str(window_handle):
                rect = getattr(win, "BoundingRectangle", None)
                if rect is not None:
                    cx = int((rect.left + rect.right) / 2)
                    cy = int((rect.top + rect.bottom) / 2)
                    return click_physical_point(cx, cy, button=button)
                win.SetFocus()
                return {"clicked": element_id, "method": "uia_window_focus"}
            ctrl = self._locate_control(win, window_handle, element_id)
            if ctrl is None:
                raise LookupError(f"Element '{element_id}' not found in window {window_handle}.")

            # Prefer UIA InvokePattern (does not steal cursor or depend on occlusion)
            if button == "left":
                try:
                    inv = ctrl.GetInvokePattern()
                    if inv is not None:
                        inv.Invoke()
                        return {"clicked": element_id, "method": "uia_invoke"}
                except Exception:
                    pass

            if button == "right":
                ctrl.RightClick(simulateMove=False)
            elif button == "double":
                ctrl.DoubleClick(simulateMove=False)
            else:
                ctrl.Click(simulateMove=False)
            return {"clicked": element_id, "method": f"uia_{button}_click"}

    def type_text(self, window_handle: int, element_id: str, text: str) -> dict[str, Any]:
        """Set text on a non-password Windows UIA control (double-checks IsPassword in executor)."""
        auto = self._import_uia()
        with auto.UIAutomationInitializerInThread(debug=False):
            win = auto.ControlFromHandle(window_handle)
            if win is None:
                raise LookupError(f"Window handle {window_handle} not found.")
            ctrl = self._locate_control(win, window_handle, element_id)
            if ctrl is None:
                raise LookupError(f"Element '{element_id}' not found in window {window_handle}.")

            if bool(getattr(ctrl, "IsPassword", False)):
                raise PermissionError("Refusing to type into a Windows password control.")

            try:
                vp = ctrl.GetValuePattern()
                if vp is not None:
                    vp.SetValue(text)
                    return {"typed_len": len(text), "method": "uia_value_pattern"}
            except Exception:
                pass

            ctrl.SetFocus()
            ctrl.SendKeys(text, waitTime=0.02)
            return {"typed_len": len(text), "method": "uia_send_keys"}

    def _locate_control(self, win: Any, window_handle: int, element_id: str) -> Any:
        """Locate control by AutomationId first, then cached Name/ControlType."""
        found = win.Control(searchDepth=8, AutomationId=element_id)
        if found.Exists(maxSearchSeconds=0.5, searchIntervalSeconds=0.05):
            return found

        cached = self._element_cache.get((window_handle, element_id))
        if cached and cached.get("name"):
            found2 = win.Control(searchDepth=8, Name=cached["name"])
            if found2.Exists(maxSearchSeconds=0.5, searchIntervalSeconds=0.05):
                return found2
        return None


def register_desktop_tools(executor: GuardedExecutor, desktop: DesktopTools) -> None:
    """Wire DesktopTools handlers into a GuardedExecutor."""
    executor.register_handler(
        "desktop_list_windows",
        lambda _args: {"windows": [w.model_dump() for w in desktop.list_windows()]},
    )
    executor.register_handler(
        "desktop_focus_window",
        lambda args: desktop.focus_window(window_handle=args["window_handle"]),
    )
    executor.register_handler(
        "desktop_press_hotkey",
        lambda args: desktop.press_hotkey(keys=args["keys"]),
    )
    executor.register_handler(
        "desktop_read_tree",
        lambda args: desktop.read_tree(
            window_handle=args.get("window_handle"),
            max_depth=args.get("max_depth", 4),
        ),
    )
    executor.register_handler(
        "desktop_click",
        lambda args: desktop.click(
            window_handle=args["window_handle"],
            element_id=args["element_id"],
            button=args.get("button", "left"),
        ),
    )
    executor.register_handler(
        "desktop_type",
        lambda args: desktop.type_text(
            window_handle=args["window_handle"],
            element_id=args["element_id"],
            text=args["text"],
        ),
    )
