"""Cross-platform desktop perception and guarded action tools (Windows UIA & macOS Accessibility/Quartz)."""

from __future__ import annotations

import ctypes
import json
import subprocess
import sys
import time
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from spacewalk.config import SpacewalkConfig
from spacewalk.desktop.display import enable_per_monitor_dpi_awareness, list_monitors
from spacewalk.policy.executor import GuardedExecutor
from spacewalk.policy.models import BoundingBox, TargetFingerprint
from spacewalk.policy.redaction import is_capture_blocked


if sys.platform == "win32":
    import ctypes.wintypes as wintypes

    _PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    _TOKEN_QUERY = 0x0008
    _TOKEN_ELEVATION = 20

    class _TOKEN_ELEVATION_STRUCT(ctypes.Structure):
        _fields_ = [("TokenIsElevated", wintypes.DWORD)]


# macOS virtual keycodes (Carbon HIToolbox)
_MAC_KEY_MAP: dict[str, int] = {
    "a": 0x00, "s": 0x01, "d": 0x02, "f": 0x03, "h": 0x04, "g": 0x05,
    "z": 0x06, "x": 0x07, "c": 0x08, "v": 0x09, "b": 0x0B, "q": 0x0C,
    "w": 0x0D, "e": 0x0E, "r": 0x0F, "y": 0x10, "t": 0x11, "1": 0x12,
    "2": 0x13, "3": 0x14, "4": 0x15, "6": 0x16, "5": 0x17, "9": 0x19,
    "7": 0x1A, "8": 0x1C, "0": 0x1D, "o": 0x1F, "u": 0x20, "i": 0x22,
    "p": 0x23, "enter": 0x24, "return": 0x24, "l": 0x25, "j": 0x26,
    "k": 0x28, "n": 0x2D, "m": 0x2E, "tab": 0x30, "space": 0x31,
    "backspace": 0x33, "esc": 0x35, "escape": 0x35, "delete": 0x75,
    "left": 0x7B, "right": 0x7C, "down": 0x7D, "up": 0x7E,
    "f1": 0x7A, "f2": 0x78, "f3": 0x63, "f4": 0x76, "f5": 0x60, "f6": 0x61,
    "f7": 0x62, "f8": 0x64, "f9": 0x65, "f10": 0x6D, "f11": 0x67, "f12": 0x6F,
}


class WindowInfo(BaseModel):
    """Summary of a top-level desktop window."""

    model_config = ConfigDict(extra="forbid")

    window_handle: int
    title: str
    process_id: int
    app_name: str
    is_elevated: bool = False
    is_private: bool = False
    bbox: BoundingBox | None = None


class UIElementNode(BaseModel):
    """Structured desktop accessibility / UI Automation element node."""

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


def _get_process_info_darwin(pid: int) -> tuple[str, bool]:
    """Return (app_name, is_elevated) for a macOS process ID."""
    app_name = ""
    is_elevated = False
    try:
        from AppKit import NSRunningApplication  # type: ignore[import-untyped]

        app = NSRunningApplication.runningApplicationWithProcessIdentifier_(pid)
        if app is not None:
            app_name = str(app.localizedName() or "")
    except Exception:
        pass

    if not app_name:
        try:
            out = subprocess.check_output(
                ["ps", "-p", str(pid), "-o", "comm="],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=1.0,
            ).strip()
            app_name = out.rsplit("/", 1)[-1] if "/" in out else out
        except Exception:
            app_name = ""

    try:
        uid_str = subprocess.check_output(
            ["ps", "-p", str(pid), "-o", "uid="],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=1.0,
        ).strip()
        if uid_str and int(uid_str) == 0:
            is_elevated = True
    except Exception:
        pass

    return app_name, is_elevated


def get_process_info(pid: int) -> tuple[str, bool]:
    """Return (executable_basename, is_elevated) for a process ID."""
    if pid <= 0:
        return "", False
    if sys.platform == "darwin":
        return _get_process_info_darwin(pid)
    if sys.platform != "win32":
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


def _click_physical_point_darwin(x: int, y: int, button: str = "left") -> dict[str, Any]:
    """Perform a macOS Quartz CGEvent mouse click at logical screen coordinates (x, y)."""
    import Quartz  # type: ignore[import-untyped]

    point = (float(x), float(y))
    if button == "right":
        down_type = Quartz.kCGEventRightMouseDown
        up_type = Quartz.kCGEventRightMouseUp
        mouse_btn = Quartz.kCGMouseButtonRight
    else:
        down_type = Quartz.kCGEventLeftMouseDown
        up_type = Quartz.kCGEventLeftMouseUp
        mouse_btn = Quartz.kCGMouseButtonLeft

    # Move pointer first
    move_evt = Quartz.CGEventCreateMouseEvent(None, Quartz.kCGEventMouseMoved, point, mouse_btn)
    Quartz.CGEventPost(Quartz.kCGHIDEventTap, move_evt)
    time.sleep(0.02)

    clicks = 2 if button == "double" else 1
    for click_idx in range(1, clicks + 1):
        down_evt = Quartz.CGEventCreateMouseEvent(None, down_type, point, mouse_btn)
        up_evt = Quartz.CGEventCreateMouseEvent(None, up_type, point, mouse_btn)
        Quartz.CGEventSetIntegerValueField(down_evt, Quartz.kCGMouseEventClickState, click_idx)
        Quartz.CGEventSetIntegerValueField(up_evt, Quartz.kCGMouseEventClickState, click_idx)
        Quartz.CGEventPost(Quartz.kCGHIDEventTap, down_evt)
        time.sleep(0.015)
        Quartz.CGEventPost(Quartz.kCGHIDEventTap, up_evt)
        if clicks == 2 and click_idx == 1:
            time.sleep(0.04)

    return {"clicked_point": [int(x), int(y)], "button": button, "method": "macos_quartz_click"}


def click_physical_point(x: int, y: int, button: str = "left") -> dict[str, Any]:
    """Perform a DPI-aware mouse click at (x, y) on Windows or macOS."""
    if sys.platform == "darwin":
        return _click_physical_point_darwin(x, y, button=button)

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
    """Map 0..1000 [x, y] visual grounding coordinates (x=left->right, y=top->bottom) to primary display coordinates."""
    monitors = list_monitors()
    mon = next((m for m in monitors if m.is_primary), monitors[0]) if monitors else None
    if mon is None:
        raise RuntimeError("No display available for visual click.")
    px = mon.left + int(round((max(0, min(1000, norm_x)) / 1000.0) * mon.width))
    py = mon.top + int(round((max(0, min(1000, norm_y)) / 1000.0) * mon.height))
    return click_physical_point(px, py, button=button)


def _ax_copy_attr(elem: Any, attr: str) -> Any:
    """Safely read a macOS Accessibility attribute, returning None on error."""
    import ApplicationServices  # type: ignore[import-untyped]

    err, val = ApplicationServices.AXUIElementCopyAttributeValue(elem, attr, None)
    return val if err == 0 else None


def _ax_bbox(elem: Any) -> BoundingBox | None:
    """Extract BoundingBox from a macOS AXUIElement's AXPosition & AXSize."""
    try:
        import ApplicationServices  # type: ignore[import-untyped]

        pos_val = _ax_copy_attr(elem, "AXPosition")
        size_val = _ax_copy_attr(elem, "AXSize")
        if pos_val is None or size_val is None:
            return None
        ok_p, pt = ApplicationServices.AXValueGetValue(
            pos_val, ApplicationServices.kAXValueCGPointType, None
        )
        ok_s, sz = ApplicationServices.AXValueGetValue(
            size_val, ApplicationServices.kAXValueCGSizeType, None
        )
        if ok_p and ok_s:
            w = max(0, int(round(sz.width)))
            h = max(0, int(round(sz.height)))
            if w > 0 and h > 0:
                return BoundingBox(x=int(round(pt.x)), y=int(round(pt.y)), width=w, height=h)
    except Exception:
        pass
    return None


class DesktopTools:
    """Cross-platform desktop perception and action engine (Windows UIA & macOS Accessibility/Quartz)."""

    def __init__(self, config: SpacewalkConfig | None = None) -> None:
        self.config = config or SpacewalkConfig()
        enable_per_monitor_dpi_awareness()
        self._element_cache: dict[tuple[int, str], Any] = {}

    @staticmethod
    def _import_uia():
        import uiautomation as auto  # type: ignore[import-untyped]

        return auto

    def _list_windows_darwin(self) -> list[WindowInfo]:
        import Quartz  # type: ignore[import-untyped]

        opts = (
            Quartz.kCGWindowListOptionOnScreenOnly
            | Quartz.kCGWindowListExcludeDesktopElements
        )
        raw_list = Quartz.CGWindowListCopyWindowInfo(opts, Quartz.kCGNullWindowID) or []
        windows: list[WindowInfo] = []
        for entry in raw_list:
            layer = int(entry.get("kCGWindowLayer", 0) or 0)
            if layer != 0:
                continue
            wid = int(entry.get("kCGWindowNumber", 0) or 0)
            pid = int(entry.get("kCGWindowOwnerPID", 0) or 0)
            owner = str(entry.get("kCGWindowOwnerName", "") or "")
            name = str(entry.get("kCGWindowName", "") or "").strip()
            title = name or owner
            if not title or wid <= 0:
                continue

            bounds = entry.get("kCGWindowBounds") or {}
            w = max(0, int(round(float(bounds.get("Width", 0) or 0))))
            h = max(0, int(round(float(bounds.get("Height", 0) or 0))))
            if w <= 1 or h <= 1:
                continue
            bbox = BoundingBox(
                x=int(round(float(bounds.get("X", 0) or 0))),
                y=int(round(float(bounds.get("Y", 0) or 0))),
                width=w,
                height=h,
            )
            app_name = owner
            _, is_elevated = _get_process_info_darwin(pid)
            is_priv, _ = is_capture_blocked(
                app_name=app_name, window_title=title, config=self.config
            )
            windows.append(
                WindowInfo(
                    window_handle=wid,
                    title=title,
                    process_id=pid,
                    app_name=app_name,
                    is_elevated=is_elevated,
                    is_private=is_priv,
                    bbox=bbox,
                )
            )
        return windows

    def list_windows(self) -> list[WindowInfo]:
        """List visible top-level windows with elevation and private-app flags."""
        if sys.platform == "darwin":
            return self._list_windows_darwin()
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

    def _find_darwin_window(self, window_handle: int | None) -> WindowInfo:
        windows = self._list_windows_darwin()
        if window_handle is None:
            from AppKit import NSWorkspace  # type: ignore[import-untyped]

            front = NSWorkspace.sharedWorkspace().frontmostApplication()
            front_pid = int(front.processIdentifier()) if front is not None else 0
            for w in windows:
                if w.process_id == front_pid:
                    return w
            if windows:
                return windows[0]
            raise LookupError("No visible macOS windows found.")
        for w in windows:
            if w.window_handle == window_handle:
                return w
        raise LookupError(f"Window handle {window_handle} not found.")

    def _get_darwin_ax_window(self, win_info: WindowInfo) -> Any:
        import ApplicationServices  # type: ignore[import-untyped]

        if not ApplicationServices.AXIsProcessTrusted():
            raise PermissionError(
                "macOS Accessibility permission required. Enable Terminal/Python in "
                "System Settings -> Privacy & Security -> Accessibility."
            )
        app_elem = ApplicationServices.AXUIElementCreateApplication(win_info.process_id)
        ax_windows = _ax_copy_attr(app_elem, "AXWindows") or []
        for ax_w in ax_windows:
            title = str(_ax_copy_attr(ax_w, "AXTitle") or "")
            if title and title == win_info.title:
                return ax_w
        if ax_windows:
            return ax_windows[0]
        return app_elem

    def _read_tree_darwin(
        self,
        *,
        window_handle: int | None = None,
        max_depth: int = 4,
    ) -> dict[str, Any]:
        win_info = self._find_darwin_window(window_handle)
        if win_info.is_elevated:
            raise PermissionError("Reading elevated/root windows is blocked.")
        is_priv, reason = is_capture_blocked(
            app_name=win_info.app_name, window_title=win_info.title, config=self.config
        )
        if is_priv:
            raise PermissionError(reason)

        ax_root = self._get_darwin_ax_window(win_info)
        wh = win_info.window_handle
        self._element_cache = {k: v for k, v in self._element_cache.items() if k[0] != wh}
        counter = [0]

        def _walk(node: Any, depth: int) -> UIElementNode:
            counter[0] += 1
            ident = str(_ax_copy_attr(node, "AXIdentifier") or "")
            elem_id = ident if ident else f"ax-{counter[0]}"
            role = str(_ax_copy_attr(node, "AXRole") or "")
            subrole = str(_ax_copy_attr(node, "AXSubrole") or "")
            name = str(
                _ax_copy_attr(node, "AXTitle")
                or _ax_copy_attr(node, "AXDescription")
                or ""
            )
            is_pwd = subrole == "AXSecureTextField" or "secure" in subrole.lower()
            enabled_val = _ax_copy_attr(node, "AXEnabled")
            is_enabled = True if enabled_val is None else bool(enabled_val)
            bbox = _ax_bbox(node)

            val = ""
            if not is_pwd:
                raw_val = _ax_copy_attr(node, "AXValue")
                if raw_val is not None:
                    val = str(raw_val)[:500]

            self._element_cache[(wh, elem_id)] = {
                "ax_elem": node,
                "automation_id": ident,
                "name": name,
                "control_type": role,
                "is_password": is_pwd,
                "bbox": bbox,
            }

            children: list[UIElementNode] = []
            if depth < max_depth:
                ax_children = _ax_copy_attr(node, "AXChildren") or []
                for child in ax_children:
                    children.append(_walk(child, depth + 1))

            return UIElementNode(
                element_id=elem_id,
                automation_id=ident,
                name=name,
                control_type=role,
                is_password=is_pwd,
                is_enabled=is_enabled,
                value="[REDACTED:password_field]" if is_pwd else val,
                bbox=bbox,
                children=children,
            )

        tree = _walk(ax_root, 0)
        return {
            "window_handle": wh,
            "app_name": win_info.app_name,
            "title": win_info.title,
            "tree": tree.model_dump(),
        }

    def read_tree(
        self,
        *,
        window_handle: int | None = None,
        max_depth: int = 4,
    ) -> dict[str, Any]:
        """Read the accessibility / UI Automation control tree for a window (blocks private/elevated)."""
        if sys.platform == "darwin":
            return self._read_tree_darwin(window_handle=window_handle, max_depth=max_depth)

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
        if sys.platform == "darwin":
            win_info = self._find_darwin_window(window_handle)
            cached = self._element_cache.get((window_handle, element_id))
            if cached is None or "ax_elem" not in cached:
                self._read_tree_darwin(window_handle=window_handle, max_depth=4)
                cached = self._element_cache.get((window_handle, element_id))
            if cached is None or "ax_elem" not in cached:
                raise LookupError(f"Element '{element_id}' not found in window {window_handle}.")
            node = cached["ax_elem"]
            role = str(_ax_copy_attr(node, "AXRole") or "")
            subrole = str(_ax_copy_attr(node, "AXSubrole") or "")
            is_pwd = subrole == "AXSecureTextField" or "secure" in subrole.lower()
            name = str(
                _ax_copy_attr(node, "AXTitle")
                or _ax_copy_attr(node, "AXDescription")
                or ""
            )
            return TargetFingerprint(
                surface="desktop",
                origin_or_app=win_info.app_name,
                window_handle=window_handle,
                window_title=win_info.title,
                element_id=element_id,
                element_role=role,
                element_text=name,
                element_type="password" if is_pwd else role.lower(),
                is_password=is_pwd,
                is_elevated=win_info.is_elevated,
                bbox=_ax_bbox(node),
            )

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
        """Restore (if minimized) and bring a background window to the foreground."""
        if sys.platform == "darwin":
            from AppKit import (  # type: ignore[import-untyped]
                NSApplicationActivateIgnoringOtherApps,
                NSRunningApplication,
            )

            win_info = self._find_darwin_window(int(window_handle))
            app = NSRunningApplication.runningApplicationWithProcessIdentifier_(win_info.process_id)
            if app is None:
                raise LookupError(f"Application for window {window_handle} not found.")
            ok = bool(app.activateWithOptions_(NSApplicationActivateIgnoringOtherApps))
            try:
                import ApplicationServices  # type: ignore[import-untyped]

                if ApplicationServices.AXIsProcessTrusted():
                    ax_win = self._get_darwin_ax_window(win_info)
                    ApplicationServices.AXUIElementPerformAction(ax_win, "AXRaise")
            except Exception:
                pass
            time.sleep(0.15)
            return {"focused": ok, "window_handle": int(window_handle)}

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
        """Send a key or key chord (e.g. ['ctrl', 'v'], ['cmd', 'v'], ['enter']) to the foreground window."""
        if sys.platform == "darwin":
            import Quartz  # type: ignore[import-untyped]

            mod_flags = 0
            primary_codes: list[int] = []
            for k in keys:
                kl = k.strip().lower()
                if kl in {"cmd", "command", "meta", "super", "win"}:
                    mod_flags |= Quartz.kCGEventFlagMaskCommand
                elif kl in {"ctrl", "control"}:
                    mod_flags |= Quartz.kCGEventFlagMaskControl
                elif kl in {"alt", "option", "opt"}:
                    mod_flags |= Quartz.kCGEventFlagMaskAlternate
                elif kl == "shift":
                    mod_flags |= Quartz.kCGEventFlagMaskShift
                elif kl in _MAC_KEY_MAP:
                    primary_codes.append(_MAC_KEY_MAP[kl])
                else:
                    raise ValueError(f"Unsupported key '{k}'")

            for kc in primary_codes:
                down = Quartz.CGEventCreateKeyboardEvent(None, kc, True)
                if mod_flags:
                    Quartz.CGEventSetFlags(down, mod_flags)
                Quartz.CGEventPost(Quartz.kCGHIDEventTap, down)
                time.sleep(0.015)
            for kc in reversed(primary_codes):
                up = Quartz.CGEventCreateKeyboardEvent(None, kc, False)
                if mod_flags:
                    Quartz.CGEventSetFlags(up, mod_flags)
                Quartz.CGEventPost(Quartz.kCGHIDEventTap, up)
                time.sleep(0.015)
            return {"pressed": keys}

        vk_map: dict[str, int] = {
            "ctrl": 0x11,
            "control": 0x11,
            "alt": 0x12,
            "shift": 0x10,
            "win": 0x5B,
            "cmd": 0x5B,
            "command": 0x5B,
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
        """Invoke or click a desktop control (or Gemini visual-grounding point)."""
        # Support Gemini's native visual grounding format {"point": [x, y]}
        pt = _parse_visual_point(element_id)
        if pt is not None:
            return click_normalized_point(pt[0], pt[1], button=button)

        if sys.platform == "darwin":
            win_info = self._find_darwin_window(window_handle)
            if element_id == str(window_handle):
                if win_info.bbox is not None:
                    cx = win_info.bbox.x + win_info.bbox.width // 2
                    cy = win_info.bbox.y + win_info.bbox.height // 2
                    return click_physical_point(cx, cy, button=button)
                self.focus_window(window_handle)
                return {"clicked": element_id, "method": "macos_window_focus"}

            cached = self._element_cache.get((window_handle, element_id))
            if cached is None or "ax_elem" not in cached:
                self._read_tree_darwin(window_handle=window_handle, max_depth=4)
                cached = self._element_cache.get((window_handle, element_id))
            if cached is None or "ax_elem" not in cached:
                raise LookupError(f"Element '{element_id}' not found in window {window_handle}.")

            if button == "left":
                try:
                    import ApplicationServices  # type: ignore[import-untyped]

                    err = ApplicationServices.AXUIElementPerformAction(cached["ax_elem"], "AXPress")
                    if err == 0:
                        return {"clicked": element_id, "method": "macos_ax_press"}
                except Exception:
                    pass

            bbox = _ax_bbox(cached["ax_elem"]) or cached.get("bbox")
            if bbox is not None:
                cx = bbox.x + bbox.width // 2
                cy = bbox.y + bbox.height // 2
                return click_physical_point(cx, cy, button=button)
            raise RuntimeError(f"Could not determine screen bounds for element '{element_id}'.")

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
        """Set text on a non-password desktop control (double-checks password fields)."""
        if sys.platform == "darwin":
            import ApplicationServices  # type: ignore[import-untyped]
            import Quartz  # type: ignore[import-untyped]

            cached = self._element_cache.get((window_handle, element_id))
            if cached is None or "ax_elem" not in cached:
                self._read_tree_darwin(window_handle=window_handle, max_depth=4)
                cached = self._element_cache.get((window_handle, element_id))
            if cached is None or "ax_elem" not in cached:
                raise LookupError(f"Element '{element_id}' not found in window {window_handle}.")

            node = cached["ax_elem"]
            subrole = str(_ax_copy_attr(node, "AXSubrole") or "")
            if subrole == "AXSecureTextField" or "secure" in subrole.lower():
                raise PermissionError("Refusing to type into a macOS password control.")

            err = ApplicationServices.AXUIElementSetAttributeValue(node, "AXValue", text)
            if err == 0:
                return {"typed_len": len(text), "method": "macos_ax_value"}

            # Fallback: focus element and post Unicode CGEvent keystrokes
            ApplicationServices.AXUIElementSetAttributeValue(node, "AXFocused", True)
            for ch in text:
                down = Quartz.CGEventCreateKeyboardEvent(None, 0, True)
                Quartz.CGEventKeyboardSetUnicodeString(down, len(ch), ch)
                Quartz.CGEventPost(Quartz.kCGHIDEventTap, down)
                up = Quartz.CGEventCreateKeyboardEvent(None, 0, False)
                Quartz.CGEventKeyboardSetUnicodeString(up, len(ch), ch)
                Quartz.CGEventPost(Quartz.kCGHIDEventTap, up)
                time.sleep(0.01)
            return {"typed_len": len(text), "method": "macos_quartz_unicode"}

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
