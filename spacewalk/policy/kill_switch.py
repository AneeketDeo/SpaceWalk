"""Global OS-level kill switch hotkey (Windows RegisterHotKey / macOS Quartz) and halt flag."""

from __future__ import annotations

import ctypes
import sys
import threading
from collections.abc import Callable

if sys.platform == "win32":
    import ctypes.wintypes as wintypes


_MOD_ALT = 0x0001
_MOD_CONTROL = 0x0002
_MOD_SHIFT = 0x0004
_MOD_WIN = 0x0008
_MOD_NOREPEAT = 0x4000

_WM_HOTKEY = 0x0312
_WM_QUIT = 0x0012

_SPECIAL_VK: dict[str, int] = {
    "PAUSE": 0x13,
    "ESCAPE": 0x1B,
    "ESC": 0x1B,
    "F1": 0x70,
    "F2": 0x71,
    "F3": 0x72,
    "F4": 0x73,
    "F5": 0x74,
    "F6": 0x75,
    "F7": 0x76,
    "F8": 0x77,
    "F9": 0x78,
    "F10": 0x79,
    "F11": 0x7A,
    "F12": 0x7B,
}

# macOS virtual keycodes (Carbon HIToolbox / Events.h)
_MAC_KEYCODES: dict[str, int] = {
    "A": 0x00, "S": 0x01, "D": 0x02, "F": 0x03, "H": 0x04, "G": 0x05,
    "Z": 0x06, "X": 0x07, "C": 0x08, "V": 0x09, "B": 0x0B, "Q": 0x0C,
    "W": 0x0D, "E": 0x0E, "R": 0x0F, "Y": 0x10, "T": 0x11, "1": 0x12,
    "2": 0x13, "3": 0x14, "4": 0x15, "6": 0x16, "5": 0x17, "9": 0x19,
    "7": 0x1A, "8": 0x1C, "0": 0x1D, "O": 0x1F, "U": 0x20, "I": 0x22,
    "P": 0x23, "L": 0x25, "J": 0x26, "K": 0x28, "N": 0x2D, "M": 0x2E,
    "ESC": 0x35, "ESCAPE": 0x35,
    "F1": 0x7A, "F2": 0x78, "F3": 0x63, "F4": 0x76, "F5": 0x60, "F6": 0x61,
    "F7": 0x62, "F8": 0x64, "F9": 0x65, "F10": 0x6D, "F11": 0x67, "F12": 0x6F,
}


def parse_hotkey(hotkey: str) -> tuple[int, int]:
    """Parse a hotkey string like 'Ctrl+Alt+Shift+K' into Win32 (modifiers, vk)."""
    parts = [p.strip().upper() for p in hotkey.split("+") if p.strip()]
    if not parts:
        raise ValueError("Hotkey string cannot be empty")

    modifiers = _MOD_NOREPEAT
    vk: int | None = None

    for part in parts:
        if part in {"CTRL", "CONTROL"}:
            modifiers |= _MOD_CONTROL
        elif part in {"ALT", "OPTION", "OPT"}:
            modifiers |= _MOD_ALT
        elif part == "SHIFT":
            modifiers |= _MOD_SHIFT
        elif part in {"WIN", "SUPER", "META", "CMD", "COMMAND"}:
            modifiers |= _MOD_WIN
        elif part in _SPECIAL_VK:
            vk = _SPECIAL_VK[part]
        elif len(part) == 1 and part.isalnum():
            vk = ord(part)
        else:
            raise ValueError(f"Unsupported hotkey token: '{part}'")

    if vk is None:
        raise ValueError(f"Hotkey '{hotkey}' is missing a primary key")
    return modifiers, vk


def _parse_macos_hotkey(hotkey: str) -> tuple[int, int]:
    """Parse a hotkey string into macOS (Quartz modifier mask, virtual keycode)."""
    import Quartz  # type: ignore[import-untyped]

    parts = [p.strip().upper() for p in hotkey.split("+") if p.strip()]
    mask = 0
    keycode: int | None = None
    for part in parts:
        if part in {"CTRL", "CONTROL"}:
            mask |= Quartz.kCGEventFlagMaskControl
        elif part in {"ALT", "OPTION", "OPT"}:
            mask |= Quartz.kCGEventFlagMaskAlternate
        elif part == "SHIFT":
            mask |= Quartz.kCGEventFlagMaskShift
        elif part in {"WIN", "SUPER", "META", "CMD", "COMMAND"}:
            mask |= Quartz.kCGEventFlagMaskCommand
        elif part in _MAC_KEYCODES:
            keycode = _MAC_KEYCODES[part]
        else:
            raise ValueError(f"Unsupported macOS hotkey token: '{part}'")
    if keycode is None:
        raise ValueError(f"Hotkey '{hotkey}' is missing a primary key")
    return mask, keycode


class KillSwitch:
    """Thread-safe global kill switch backed by Windows RegisterHotKey or macOS Quartz."""

    def __init__(
        self,
        hotkey: str = "Ctrl+Alt+Shift+K",
        on_trigger: Callable[[str], None] | None = None,
    ) -> None:
        self.hotkey = hotkey
        self._on_trigger = on_trigger
        self._triggered = threading.Event()
        self._reason: str = ""
        self._thread: threading.Thread | None = None
        self._thread_id: int | None = None
        self._stop_event = threading.Event()
        self._ready = threading.Event()
        self._registered = False
        self._last_error: int = 0
        self._hotkey_id = 0x5357  # 'SW'

    @property
    def is_triggered(self) -> bool:
        return self._triggered.is_set()

    @property
    def reason(self) -> str:
        return self._reason

    @property
    def is_hotkey_registered(self) -> bool:
        return self._registered

    @property
    def last_error(self) -> int:
        return self._last_error

    def trigger(self, reason: str = "manual") -> None:
        """Engage the kill switch immediately."""
        self._reason = reason
        self._triggered.set()
        if self._on_trigger is not None:
            self._on_trigger(reason)

    def reset(self) -> None:
        """Clear the kill switch (explicit user reset)."""
        self._reason = ""
        self._triggered.clear()

    def start_hotkey_listener(self, timeout_sec: float = 2.0) -> bool:
        """Register the OS-level global hotkey in a background daemon thread."""
        if self._thread is not None and self._thread.is_alive():
            return self._registered

        if sys.platform == "darwin":
            return self._start_darwin_listener(timeout_sec=timeout_sec)
        if sys.platform != "win32":
            return False

        modifiers, vk = parse_hotkey(self.hotkey)
        self._ready.clear()
        self._registered = False

        def _worker() -> None:
            user32 = ctypes.windll.user32
            kernel32 = ctypes.windll.kernel32
            self._thread_id = kernel32.GetCurrentThreadId()

            ok = bool(user32.RegisterHotKey(None, self._hotkey_id, modifiers, vk))
            self._last_error = 0 if ok else int(kernel32.GetLastError())
            self._registered = ok
            self._ready.set()
            if not ok:
                return

            try:
                msg = wintypes.MSG()
                while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                    if msg.message == _WM_HOTKEY and msg.wParam == self._hotkey_id:
                        self.trigger(f"global_hotkey:{self.hotkey}")
            finally:
                user32.UnregisterHotKey(None, self._hotkey_id)
                self._registered = False

        self._thread = threading.Thread(
            target=_worker, name="spacewalk-killswitch", daemon=True
        )
        self._thread.start()
        self._ready.wait(timeout=timeout_sec)
        return self._registered

    def _start_darwin_listener(self, timeout_sec: float = 2.0) -> bool:
        """Poll macOS Quartz keyboard state in a daemon thread to detect the global kill-switch."""
        try:
            import Quartz  # type: ignore[import-untyped]

            req_mask, keycode = _parse_macos_hotkey(self.hotkey)
        except Exception:
            return False

        self._stop_event.clear()
        self._ready.clear()
        self._registered = False

        def _worker() -> None:
            state_id = Quartz.kCGEventSourceStateCombinedSessionState
            self._registered = True
            self._ready.set()
            was_down = False
            try:
                while not self._stop_event.is_set():
                    try:
                        flags = Quartz.CGEventSourceFlagsState(state_id)
                        key_down = bool(Quartz.CGEventSourceKeyState(state_id, keycode))
                        combo_down = key_down and ((flags & req_mask) == req_mask)
                        if combo_down and not was_down:
                            self.trigger(f"global_hotkey:{self.hotkey}")
                        was_down = combo_down
                    except Exception:
                        pass
                    self._stop_event.wait(0.02)
            finally:
                self._registered = False

        self._thread = threading.Thread(
            target=_worker, name="spacewalk-killswitch", daemon=True
        )
        self._thread.start()
        self._ready.wait(timeout=timeout_sec)
        return self._registered

    def stop_hotkey_listener(self) -> None:
        """Unregister the global hotkey and stop the listener thread."""
        self._stop_event.set()
        if sys.platform == "win32" and self._thread_id is not None:
            ctypes.windll.user32.PostThreadMessageW(self._thread_id, _WM_QUIT, 0, 0)
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self._thread = None
        self._thread_id = None
        self._registered = False
