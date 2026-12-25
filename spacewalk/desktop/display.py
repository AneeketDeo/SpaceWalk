"""DPI-aware multi-monitor geometry and redacted screenshot capture for Windows and macOS."""

from __future__ import annotations

import ctypes
import sys
from pydantic import BaseModel, ConfigDict

import mss
from PIL import Image

from spacewalk.config import SpacewalkConfig
from spacewalk.policy.models import BoundingBox
from spacewalk.policy.redaction import Redactor, is_capture_blocked


if sys.platform == "win32":
    import ctypes.wintypes as wintypes

    _DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = ctypes.c_void_p(-4)
    _MDT_EFFECTIVE_DPI = 0

    class _MONITORINFOEXW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("rcMonitor", wintypes.RECT),
            ("rcWork", wintypes.RECT),
            ("dwFlags", wintypes.DWORD),
            ("szDevice", wintypes.WCHAR * 32),
        ]


class MonitorInfo(BaseModel):
    """Physical/logical and DPI metadata for a single display."""

    model_config = ConfigDict(extra="forbid")

    index: int
    device_name: str
    is_primary: bool
    left: int
    top: int
    width: int
    height: int
    dpi_x: int = 96
    dpi_y: int = 96

    @property
    def scale_factor(self) -> float:
        return round(self.dpi_x / 96.0, 4)

    def to_local_coords(self, virtual_x: int, virtual_y: int) -> tuple[int, int]:
        """Convert virtual-desktop coordinates to monitor-local pixel coordinates."""
        return virtual_x - self.left, virtual_y - self.top

    def to_virtual_coords(self, local_x: int, local_y: int) -> tuple[int, int]:
        """Convert monitor-local pixel coordinates to virtual-desktop coordinates."""
        return local_x + self.left, local_y + self.top


def enable_per_monitor_dpi_awareness() -> bool:
    """Enable Per-Monitor V2 DPI awareness on Windows (native on macOS)."""
    if sys.platform == "darwin":
        return True
    if sys.platform != "win32":
        return False
    try:
        user32 = ctypes.windll.user32
        fn = getattr(user32, "SetProcessDpiAwarenessContext", None)
        if fn is not None:
            fn.argtypes = [ctypes.c_void_p]
            fn.restype = wintypes.BOOL
            if fn(_DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2):
                return True
        # Fallback for older Windows builds
        shcore = ctypes.windll.shcore
        shcore.SetProcessDpiAwareness(2)  # PROCESS_PER_MONITOR_DPI_AWARE
        return True
    except Exception:
        return False


def _list_monitors_darwin() -> list[MonitorInfo]:
    """Enumerate attached macOS displays via mss + AppKit NSScreen scale factor."""
    scales: list[float] = []
    try:
        from AppKit import NSScreen  # type: ignore[import-untyped]

        for scr in NSScreen.screens() or []:
            try:
                scales.append(float(scr.backingScaleFactor()))
            except Exception:
                scales.append(1.0)
    except Exception:
        pass

    monitors: list[MonitorInfo] = []
    with mss.MSS() as sct:
        # sct.monitors[0] is the combined virtual screen; [1:] are individual displays
        raw_monitors = sct.monitors[1:] if len(sct.monitors) > 1 else sct.monitors
        for idx, m in enumerate(raw_monitors):
            scale = scales[idx] if idx < len(scales) else 1.0
            dpi = max(96, int(round(96.0 * scale)))
            monitors.append(
                MonitorInfo(
                    index=idx,
                    device_name=f"DISPLAY{idx + 1}",
                    is_primary=(idx == 0),
                    left=int(m["left"]),
                    top=int(m["top"]),
                    width=int(m["width"]),
                    height=int(m["height"]),
                    dpi_x=dpi,
                    dpi_y=dpi,
                )
            )
    return monitors


def list_monitors() -> list[MonitorInfo]:
    """Enumerate all attached monitors with bounds and per-monitor DPI."""
    if sys.platform == "darwin":
        return _list_monitors_darwin()
    if sys.platform != "win32":
        return []

    monitors: list[MonitorInfo] = []
    user32 = ctypes.windll.user32
    shcore = getattr(ctypes.windll, "shcore", None)

    MONITORENUMPROC = ctypes.WINFUNCTYPE(
        wintypes.BOOL,
        wintypes.HMONITOR,
        wintypes.HDC,
        ctypes.POINTER(wintypes.RECT),
        wintypes.LPARAM,
    )

    def _callback(hmonitor, _hdc, _lprect, _lparam) -> bool:
        info = _MONITORINFOEXW()
        info.cbSize = ctypes.sizeof(_MONITORINFOEXW)
        if not user32.GetMonitorInfoW(hmonitor, ctypes.byref(info)):
            return True

        dpi_x = wintypes.UINT(96)
        dpi_y = wintypes.UINT(96)
        if shcore is not None:
            try:
                res = shcore.GetDpiForMonitor(
                    hmonitor, _MDT_EFFECTIVE_DPI, ctypes.byref(dpi_x), ctypes.byref(dpi_y)
                )
                if res != 0:
                    dpi_x.value, dpi_y.value = 96, 96
            except Exception:
                dpi_x.value, dpi_y.value = 96, 96

        rect = info.rcMonitor
        monitors.append(
            MonitorInfo(
                index=len(monitors),
                device_name=info.szDevice,
                is_primary=bool(info.dwFlags & 1),
                left=rect.left,
                top=rect.top,
                width=rect.right - rect.left,
                height=rect.bottom - rect.top,
                dpi_x=int(dpi_x.value),
                dpi_y=int(dpi_y.value),
            )
        )
        return True

    user32.EnumDisplayMonitors(None, None, MONITORENUMPROC(_callback), 0)
    return monitors


def capture_monitor_screenshot(
    *,
    monitor_index: int | None = None,
    config: SpacewalkConfig | None = None,
    active_app_name: str = "",
    active_window_title: str = "",
    active_url: str = "",
    sensitive_boxes: list[BoundingBox] | None = None,
    redactor: Redactor | None = None,
) -> tuple[Image.Image, MonitorInfo]:
    """Capture a monitor screenshot (fallback perception) with private-app block and redaction."""
    cfg = config or SpacewalkConfig()
    blocked, reason = is_capture_blocked(
        app_name=active_app_name,
        window_title=active_window_title,
        url=active_url,
        config=cfg,
    )
    if blocked:
        raise PermissionError(reason)

    monitors = list_monitors()
    if not monitors:
        raise RuntimeError("No displays detected.")

    if monitor_index is None:
        target_mon = next((m for m in monitors if m.is_primary), monitors[0])
    else:
        if not (0 <= monitor_index < len(monitors)):
            raise ValueError(f"Monitor index {monitor_index} out of range (0..{len(monitors)-1})")
        target_mon = monitors[monitor_index]

    region = {
        "left": target_mon.left,
        "top": target_mon.top,
        "width": target_mon.width,
        "height": target_mon.height,
    }
    with mss.MSS() as sct:
        shot = sct.grab(region)
        img = Image.frombytes("RGB", shot.size, shot.rgb)

    # On macOS Retina displays, mss returns physical pixels (e.g. 2x logical points).
    # Resize to logical monitor dimensions so CGEvent clicks & redaction boxes align 1:1.
    if img.size != (target_mon.width, target_mon.height):
        img = img.resize((target_mon.width, target_mon.height), Image.Resampling.LANCZOS)

    if sensitive_boxes:
        local_boxes = [
            BoundingBox(
                x=b.x - target_mon.left,
                y=b.y - target_mon.top,
                width=b.width,
                height=b.height,
            )
            for b in sensitive_boxes
        ]
        img = (redactor or Redactor()).redact_screenshot(img, local_boxes)

    return img, target_mon


def _get_cursor_pos() -> tuple[int, int] | None:
    if sys.platform == "win32":
        pt = wintypes.POINT()
        if ctypes.windll.user32.GetCursorPos(ctypes.byref(pt)):
            return int(pt.x), int(pt.y)
        return None
    if sys.platform == "darwin":
        try:
            import Quartz  # type: ignore[import-untyped]

            evt = Quartz.CGEventCreate(None)
            if evt is not None:
                loc = Quartz.CGEventGetLocation(evt)
                return int(round(loc.x)), int(round(loc.y))
        except Exception:
            return None
    return None


def annotate_frame_for_vision(image: Image.Image, monitor: MonitorInfo) -> Image.Image:
    """Overlay a cyan 100..900 coordinate ruler and live red/white cursor crosshair for pinpoint aim."""
    from PIL import ImageDraw

    out = image.copy()
    draw = ImageDraw.Draw(out)
    w, h = out.size

    # Top (X) and Left (Y) cyan coordinate ticks (100..900)
    for tick in range(100, 1000, 100):
        tx = int(round(w * tick / 1000.0))
        ty = int(round(h * tick / 1000.0))
        draw.line([(tx, 0), (tx, 14)], fill=(0, 230, 255), width=2)
        draw.text((tx + 3, 2), str(tick), fill=(0, 230, 255))
        draw.line([(0, ty), (14, ty)], fill=(0, 230, 255), width=2)
        draw.text((4, ty + 2), str(tick), fill=(0, 230, 255))

    # Red-and-white crosshair at current mouse cursor position
    cursor = _get_cursor_pos()
    if cursor is not None:
        lx, ly = monitor.to_local_coords(cursor[0], cursor[1])
        if 0 <= lx < w and 0 <= ly < h:
            r = 14
            draw.ellipse([lx - r, ly - r, lx + r, ly + r], outline=(255, 255, 255), width=3)
            draw.ellipse([lx - r + 2, ly - r + 2, lx + r - 2, ly + r - 2], outline=(239, 68, 68), width=2)
            draw.line([(lx - r - 6, ly), (lx + r + 6, ly)], fill=(239, 68, 68), width=2)
            draw.line([(lx, ly - r - 6), (lx, ly + r + 6)], fill=(239, 68, 68), width=2)
    return out
