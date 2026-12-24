"""Runnable Milestone 3 demo: DPI/multi-monitor, Windows UIA on mock window, and PySide6 overlay."""

from __future__ import annotations

import argparse
from pathlib import Path

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication

from spacewalk.agent.loop import AgentLoop
from spacewalk.config import SpacewalkConfig
from spacewalk.desktop.display import (
    capture_monitor_screenshot,
    enable_per_monitor_dpi_awareness,
    list_monitors,
)
from spacewalk.desktop.uia import DesktopTools, register_desktop_tools
from spacewalk.policy.audit import AuditLogger
from spacewalk.policy.executor import GuardedExecutor
from spacewalk.policy.models import ToolCallRequest
from spacewalk.ui.overlay import MockDesktopTestWindow, SpacewalkOverlay


def run_demo(*, interactive: bool = False) -> None:
    dpi_ok = enable_per_monitor_dpi_awareness()
    monitors = list_monitors()
    print("=== Spacewalk Milestone 3 Demo ===")
    print(f"[1] Per-Monitor V2 DPI awareness enabled: {dpi_ok}")
    print(f"[1b] Detected {len(monitors)} monitor(s):")
    for m in monitors:
        print(
            f"     - [{m.index}] {m.device_name} primary={m.is_primary} "
            f"rect=({m.left},{m.top},{m.width}x{m.height}) dpi={m.dpi_x} scale={m.scale_factor}x"
        )

    audit_path = Path("audit/milestone3_demo.jsonl")
    if audit_path.exists():
        audit_path.unlink()

    config = SpacewalkConfig(audit_log_path=audit_path)
    desktop = DesktopTools(config=config)
    executor = GuardedExecutor(
        config=config,
        audit_logger=AuditLogger(audit_path),
        confirm_callback=lambda _d: False,
    )
    register_desktop_tools(executor, desktop)

    app = QApplication.instance() or QApplication([])
    test_win = MockDesktopTestWindow()
    overlay = SpacewalkOverlay(
        kill_switch=executor.kill_switch,
        active_model="gemini-4-live",
        spend_cap_usd=config.spending_cap_session_usd,
    )
    test_win.show()
    overlay.show()
    app.processEvents()

    hwnd = int(test_win.winId())
    print(f"[2] Launched isolated MockDesktopTestWindow (hwnd={hwnd}) + PySide6 Overlay")

    # Test real Windows UIA list_windows & read_tree on our mock test window
    windows = desktop.list_windows()
    found_mock = any(w.window_handle == hwnd for w in windows)
    print(f"[3] desktop_list_windows found mock window: {found_mock} (total visible={len(windows)})")

    tree_data = desktop.read_tree(window_handle=hwnd, max_depth=3)
    print(f"[3b] desktop_read_tree title='{tree_data['title']}' children={len(tree_data['tree']['children'])}")

    # Test DPI-aware fallback screenshot capture
    img, mon = capture_monitor_screenshot(config=config, active_app_name="python.exe")
    print(f"[4] Fallback screenshot captured: {img.size[0]}x{img.size[1]} on {mon.device_name}")

    # Test Observe-Decide-Policy-Act-Verify loop with 2-failure pause
    fail_counter = [0]

    def _decider(_state, _obs):
        fail_counter[0] += 1
        return ToolCallRequest(
            action_id=f"loop-fail-{fail_counter[0]}",
            tool_name="read_cookies",  # always denied -> triggers 2-failure pause
            arguments={},
        )

    loop = AgentLoop(
        executor=executor,
        observer=lambda: {"summary": "Mock window ready"},
        decider=_decider,
        verifier=lambda _b, _p, _r, _a: (True, "ok"),
    )
    state = loop.run("Demo 2-failure pause")
    print(f"[5] AgentLoop 2-failure pause: status={state.status}, failures={state.consecutive_failures}")
    overlay.set_status(state.status)
    overlay.append_transcript("Milestone 3 desktop tools + overlay verified.")

    if interactive:
        print("[6] Interactive mode: close the overlay window to exit.")
        app.exec()
    else:
        QTimer.singleShot(250, app.quit)
        app.exec()
        test_win.close()
        overlay.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Spacewalk Milestone 3 Demo")
    parser.add_argument("--interactive", action="store_true", help="Keep PySide6 overlay open interactively")
    args = parser.parse_args()
    run_demo(interactive=args.interactive)


if __name__ == "__main__":
    main()
