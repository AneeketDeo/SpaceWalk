"""Global double-tap Ctrl detector for toggling Spacewalk voice ON/OFF."""

from __future__ import annotations

import ctypes
import sys
import threading
import time
from collections.abc import Callable


_VK_CONTROL = 0x11
_VK_LCONTROL = 0xA2
_VK_RCONTROL = 0xA3
_CTRL_VKS = frozenset({_VK_CONTROL, _VK_LCONTROL, _VK_RCONTROL})


class DoubleTapCtrlDetector:
    """Pure state machine detecting two clean Ctrl taps within a configurable window.

    Ignores Ctrl+key chords (e.g., Ctrl+C, Ctrl+V) and long holds so normal shortcuts
    never accidentally toggle voice.
    """

    def __init__(
        self,
        *,
        window_sec: float = 0.45,
        max_tap_hold_sec: float = 0.30,
        cooldown_sec: float = 0.35,
    ) -> None:
        self.window_sec = window_sec
        self.max_tap_hold_sec = max_tap_hold_sec
        self.cooldown_sec = cooldown_sec

        self._ctrl_down: bool = False
        self._press_ts: float = 0.0
        self._chord_dirty: bool = False
        self._last_tap_release_ts: float = 0.0
        self._last_trigger_ts: float = 0.0

    def update(self, *, ctrl_pressed: bool, other_key_pressed: bool, now: float) -> bool:
        """Advance state machine; returns True on the exact release of the second clean Ctrl tap."""
        if ctrl_pressed and other_key_pressed:
            self._chord_dirty = True

        # Rising edge: Ctrl pressed
        if ctrl_pressed and not self._ctrl_down:
            self._ctrl_down = True
            self._press_ts = now
            self._chord_dirty = other_key_pressed
            return False

        # Falling edge: Ctrl released
        if not ctrl_pressed and self._ctrl_down:
            self._ctrl_down = False
            hold_dur = now - self._press_ts
            is_clean_tap = (not self._chord_dirty) and (hold_dur <= self.max_tap_hold_sec)
            self._chord_dirty = False

            if not is_clean_tap:
                self._last_tap_release_ts = 0.0
                return False

            if (now - self._last_trigger_ts) < self.cooldown_sec:
                return False

            if self._last_tap_release_ts > 0 and (now - self._last_tap_release_ts) <= self.window_sec:
                self._last_tap_release_ts = 0.0
                self._last_trigger_ts = now
                return True

            self._last_tap_release_ts = now
            return False

        return False


class GlobalDoubleTapCtrlListener:
    """Background Windows listener polling GetAsyncKeyState to trigger on double-tap Ctrl."""

    def __init__(
        self,
        on_double_tap: Callable[[], None],
        *,
        window_sec: float = 0.45,
        poll_interval_sec: float = 0.015,
    ) -> None:
        self._on_double_tap = on_double_tap
        self._detector = DoubleTapCtrlDetector(window_sec=window_sec)
        self._poll_interval_sec = poll_interval_sec
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> bool:
        if sys.platform != "win32":
            return False
        if self._thread is not None and self._thread.is_alive():
            return True
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._loop, name="spacewalk-double-ctrl", daemon=True
        )
        self._thread.start()
        return True

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=1.5)
        self._thread = None

    def _loop(self) -> None:
        user32 = ctypes.windll.user32
        get_key = user32.GetAsyncKeyState
        # Check common printable/function/modifier VKs (excluding Ctrl itself) to filter chords like Ctrl+C
        other_vks = [
            vk
            for vk in range(0x08, 0xDF)
            if vk not in _CTRL_VKS and vk not in (0x01, 0x02, 0x04)
        ]

        while not self._stop_event.is_set():
            ctrl_down = bool(get_key(_VK_CONTROL) & 0x8000)
            other_down = False
            if ctrl_down:
                for vk in other_vks:
                    if get_key(vk) & 0x8000:
                        other_down = True
                        break

            if self._detector.update(
                ctrl_pressed=ctrl_down,
                other_key_pressed=other_down,
                now=time.monotonic(),
            ):
                try:
                    self._on_double_tap()
                except Exception:
                    pass

            self._stop_event.wait(self._poll_interval_sec)
