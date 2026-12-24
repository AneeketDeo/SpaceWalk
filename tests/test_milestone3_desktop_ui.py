"""Unit and integration tests for Milestone 3 (Desktop UIA, DPI/multi-monitor, AgentLoop, PySide6 UI)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from spacewalk.agent.loop import AgentLoop
from spacewalk.config import SpacewalkConfig
from spacewalk.desktop.display import (
    MonitorInfo,
    capture_monitor_screenshot,
    enable_per_monitor_dpi_awareness,
    list_monitors,
)
from spacewalk.desktop.uia import DesktopTools
from spacewalk.policy.audit import AuditLogger
from spacewalk.policy.executor import GuardedExecutor
from spacewalk.policy.kill_switch import KillSwitch
from spacewalk.policy.models import BoundingBox, PolicyDecision, ToolCallRequest, Verdict


def test_monitor_info_negative_coords_and_dpi_scaling() -> None:
    mon = MonitorInfo(
        index=1,
        device_name="\\\\.\\DISPLAY1",
        is_primary=False,
        left=-1920,
        top=0,
        width=1920,
        height=1200,
        dpi_x=120,
        dpi_y=120,
    )
    assert mon.scale_factor == 1.25
    assert mon.to_local_coords(-1820, 50) == (100, 50)
    assert mon.to_virtual_coords(100, 50) == (-1820, 50)


def test_windows_monitors_and_private_screenshot_block() -> None:
    enable_per_monitor_dpi_awareness()
    monitors = list_monitors()
    assert len(monitors) >= 1
    assert any(m.is_primary for m in monitors)
    for m in monitors:
        assert m.width > 0 and m.height > 0
        assert m.dpi_x >= 96

    cfg = SpacewalkConfig()
    with pytest.raises(PermissionError, match="private app"):
        capture_monitor_screenshot(config=cfg, active_app_name="KeePassXC.exe")

    img, mon = capture_monitor_screenshot(
        config=cfg,
        active_app_name="python.exe",
        sensitive_boxes=[BoundingBox(x=monitors[0].left, y=monitors[0].top, width=20, height=20)],
    )
    assert img.size == (mon.width, mon.height)


def test_agent_loop_happy_path_and_two_failure_pause(tmp_path: Path) -> None:
    audit_path = tmp_path / "m3_loop.jsonl"
    cfg = SpacewalkConfig(audit_log_path=audit_path, max_consecutive_failures=2)
    executor = GuardedExecutor(config=cfg, audit_logger=AuditLogger(audit_path))

    # 1. Happy path: 1 verified step then complete
    clicked = {"done": False}
    executor.register_handler("click", lambda _args: clicked.__setitem__("done", True) or {"ok": True})

    def decider_ok(state, _obs):
        if clicked["done"]:
            return None
        return ToolCallRequest(
            action_id="ok-step-1",
            tool_name="click",
            arguments={"tab_id": 1, "element_id": "btn-1"},
        )

    loop_ok = AgentLoop(
        executor=executor,
        observer=lambda: {"summary": f"done={clicked['done']}"},
        decider=decider_ok,
        verifier=lambda _b, _p, _r, _a: (clicked["done"], "verified click"),
    )
    st_ok = loop_ok.run("Click btn-1")
    assert st_ok.status == "completed"
    assert len(st_ok.steps) == 1
    assert st_ok.steps[0].verified is True

    # 2. Two consecutive failures -> pause and ask user
    n = [0]

    def decider_fail(_state, _obs):
        n[0] += 1
        return ToolCallRequest(
            action_id=f"fail-step-{n[0]}",
            tool_name="read_cookies",
            arguments={},
        )

    loop_fail = AgentLoop(
        executor=executor,
        observer=lambda: {"summary": "waiting"},
        decider=decider_fail,
        verifier=lambda _b, _p, _r, _a: (True, "ok"),
    )
    st_fail = loop_fail.run("Try forbidden tool")
    assert st_fail.status == "paused_for_user"
    assert st_fail.consecutive_failures == 2
    assert "2 consecutive failures" in st_fail.pause_reason

    # 3. Kill switch halts loop immediately
    executor.kill_switch.trigger("test_halt")
    st_halt = loop_fail.run("Should halt")
    assert st_halt.status == "halted"


def test_pyside6_overlay_confirmation_and_mock_window_uia() -> None:
    from PySide6.QtWidgets import QApplication, QLineEdit

    from spacewalk.ui.overlay import ConfirmationDialog, MockDesktopTestWindow, SpacewalkOverlay

    app = QApplication.instance() or QApplication([])
    ks = KillSwitch(hotkey="Ctrl+Alt+Shift+K")
    submitted: list[str] = []
    dry_toggles: list[bool] = []

    overlay = SpacewalkOverlay(
        kill_switch=ks,
        active_model="gemini-4-live",
        spend_cap_usd=2.00,
        on_submit=submitted.append,
    )
    overlay.dry_run_toggled.connect(dry_toggles.append)

    overlay.set_active_model("ollama/qwen3-vl:8b")
    assert "qwen3-vl:8b" in overlay.model_badge.text()
    overlay.set_spend(0.1234)
    assert "$0.1234 / $2.00" in overlay.spend_label.text()

    overlay.input_box.setText("Check mock window")
    overlay.send_btn.click()
    assert submitted == ["Check mock window"]

    overlay.dry_run_checkbox.setChecked(True)
    assert dry_toggles == [True]

    # Clicking STOP button triggers KillSwitch
    assert ks.is_triggered is False
    overlay.stop_btn.click()
    assert ks.is_triggered is True
    assert "HALTED" in overlay.status_label.text()

    # Confirmation dialog renders exact action & prompt
    dlg = ConfirmationDialog(
        PolicyDecision(
            verdict=Verdict.REQUIRE_CONFIRMATION,
            rule_id="CONFIRMATION_REQUIRED",
            reason="Confirm delete",
            action_id="a-1",
            tool_name="delete_item",
            redacted_arguments={"target_description": "mock.txt"},
            confirmation_prompt="Confirm action 'delete_item' on [mock.txt]?",
        )
    )
    assert "Confirm" in dlg.windowTitle()
    dlg.close()

    # Isolated MockDesktopTestWindow with real password field + UIA inspection
    test_win = MockDesktopTestWindow()
    assert test_win.password_input.echoMode() == QLineEdit.Password
    test_win.name_input.setText("hello")
    test_win.apply_btn.click()
    assert "Applied 'hello'" in test_win.status_label.text()

    test_win.show()
    app.processEvents()
    hwnd = int(test_win.winId())

    desktop = DesktopTools()
    windows = desktop.list_windows()
    # In offscreen/sandboxed sessions, window enumeration may be empty; if present, verify UIA tree
    if any(w.window_handle == hwnd for w in windows):
        tree = desktop.read_tree(window_handle=hwnd, max_depth=3)
        assert tree["title"] == "Spacewalk Mock Test Window"

    test_win.close()
    overlay.close()
