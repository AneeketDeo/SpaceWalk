"""Pure hovering circular holographic Spacewalk HUD (Idle 3D Wireframe Globe <-> Active Cyan/Gold Synaptic Core).

Right-click the hovering circle to open the Settings & Control drawer. Left-click drag to move anywhere.
"""

from __future__ import annotations

import math
import sys
import threading
from collections.abc import Callable

from PySide6.QtCore import QPoint, QPointF, QRectF, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QPainter, QPen, QRadialGradient
from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QDoubleSpinBox,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from spacewalk.policy.kill_switch import KillSwitch
from spacewalk.policy.models import PolicyDecision


class ConfirmationDialog(QDialog):
    """Explicit confirmation modal displaying the exact action, redacted args, and target."""

    def __init__(self, decision: PolicyDecision, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Spacewalk — Confirm Action")
        self.setWindowFlags(self.windowFlags() | Qt.WindowStaysOnTopHint)
        self.setMinimumWidth(440)
        self.setStyleSheet(
            """
            QDialog { background-color: #060b14; color: #e0f2fe; font-family: 'Segoe UI'; }
            QPlainTextEdit { background-color: #0d1626; color: #bae6fd; border: 1px solid #1e3a5f; border-radius: 8px; padding: 6px; }
            QPushButton { background-color: #0284c7; color: white; border: none; border-radius: 7px; padding: 6px 14px; font-weight: 600; }
            """
        )

        layout = QVBoxLayout(self)
        title = QLabel(f"<b>Action requires confirmation:</b> <code>{decision.tool_name}</code>")
        layout.addWidget(title)

        prompt_label = QLabel(decision.confirmation_prompt or decision.reason)
        prompt_label.setWordWrap(True)
        layout.addWidget(prompt_label)

        details = QPlainTextEdit()
        details.setReadOnly(True)
        details.setMaximumHeight(110)
        details.setPlainText(
            f"Rule: {decision.rule_id}\n"
            f"Action ID: {decision.action_id}\n"
            f"Redacted Arguments: {decision.redacted_arguments}"
        )
        layout.addWidget(details)

        buttons = QDialogButtonBox(QDialogButtonBox.Cancel | QDialogButtonBox.Ok)
        buttons.button(QDialogButtonBox.Ok).setText("Approve")
        buttons.button(QDialogButtonBox.Cancel).setText("Deny")
        buttons.button(QDialogButtonBox.Cancel).setDefault(True)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)


class SettingsDialog(QDialog):
    """Settings, Controls & Live Chat window opened by right-clicking the hovering holographic orb."""

    def __init__(
        self,
        *,
        status_label: QLabel,
        model_badge: QLabel,
        spend_label: QLabel,
        voice_btn: QPushButton,
        stop_btn: QPushButton,
        dry_run_checkbox: QCheckBox,
        only_my_voice_checkbox: QCheckBox,
        step_limit_spin: QSpinBox,
        spend_cap_spin: QDoubleSpinBox,
        on_reset_session: Callable[[], None],
        transcript_view: QPlainTextEdit,
        input_box: QLineEdit,
        send_btn: QPushButton,
        on_set_api_key: Callable[[], None],
        on_enroll_voice: Callable[[], None],
        on_quit: Callable[[], None],
        kill_switch_hotkey: str,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("Spacewalk Settings & Console")
        self.setWindowFlags(Qt.Dialog | Qt.WindowStaysOnTopHint)
        self.setMinimumWidth(430)
        self.setStyleSheet(
            """
            QDialog { background-color: #060b14; color: #e0f2fe; font-family: 'Segoe UI'; font-size: 9.5pt; }
            QLabel#section { color: #38bdf8; font-size: 8.5pt; font-weight: 700; letter-spacing: 1px; margin-top: 6px; }
            QLabel#pill { background-color: #0c1628; border: 1px solid #1e3a5f; border-radius: 6px; padding: 5px 8px; }
            QPlainTextEdit, QLineEdit { background-color: #0a1220; color: #e0f2fe; border: 1px solid #1e3a5f; border-radius: 8px; padding: 6px; }
            QPushButton { background-color: #0f1d33; color: #e0f2fe; border: 1px solid #1e3a5f; border-radius: 8px; padding: 6px 12px; font-weight: 600; }
            QPushButton:hover { background-color: #162b4a; border-color: #38bdf8; }
            QPushButton#primaryBtn { background-color: #0284c7; border: none; color: #ffffff; }
            QPushButton#voiceOnBtn { background-color: #0ea5e9; color: #031522; border: 1px solid #7dd3fc; }
            QPushButton#stopBtn { background-color: #dc2626; border: 1px solid #f87171; color: #ffffff; }
            QPushButton#resumeBtn { background-color: #16a34a; border: 1px solid #4ade80; color: #ffffff; }
            QCheckBox { spacing: 8px; padding: 3px 0; }
            """
        )

        layout = QVBoxLayout(self)
        layout.setSpacing(8)
        layout.setContentsMargins(16, 14, 16, 14)

        sec_sys = QLabel("SYSTEM & MODEL")
        sec_sys.setObjectName("section")
        layout.addWidget(sec_sys)

        status_label.setObjectName("pill")
        model_badge.setObjectName("pill")
        spend_label.setObjectName("pill")
        layout.addWidget(status_label)

        row_info = QHBoxLayout()
        row_info.addWidget(model_badge, stretch=1)
        row_info.addWidget(spend_label)
        layout.addLayout(row_info)

        row_ctrl = QHBoxLayout()
        row_ctrl.addWidget(voice_btn, stretch=1)
        row_ctrl.addWidget(stop_btn)
        layout.addLayout(row_ctrl)

        cred_store_name = "macOS Keychain" if sys.platform == "darwin" else "Windows Credential Manager"
        key_btn = QPushButton(f"Set Gemini API Key ({cred_store_name})")
        key_btn.setObjectName("primaryBtn")
        key_btn.clicked.connect(on_set_api_key)
        layout.addWidget(key_btn)

        sec_voice = QLabel("VOICE ISOLATION & SAFETY")
        sec_voice.setObjectName("section")
        layout.addWidget(sec_voice)

        layout.addWidget(only_my_voice_checkbox)
        self.enroll_btn = QPushButton("Enroll My Voice (3s sample)")
        self.enroll_btn.clicked.connect(on_enroll_voice)
        layout.addWidget(self.enroll_btn)
        layout.addWidget(dry_run_checkbox)

        # Configurable session step & spend limits
        limits_row = QHBoxLayout()
        limits_row.addWidget(QLabel("Step Limit:"))
        limits_row.addWidget(step_limit_spin)
        limits_row.addWidget(QLabel("Spend Cap ($):"))
        limits_row.addWidget(spend_cap_spin)
        reset_btn = QPushButton("Reset")
        reset_btn.setToolTip("Reset current session step & spend counters")
        reset_btn.clicked.connect(on_reset_session)
        limits_row.addWidget(reset_btn)
        layout.addLayout(limits_row)

        hk = QLabel(f"Voice Toggle: Double-tap Ctrl  |  Kill Switch: {kill_switch_hotkey}")
        hk.setStyleSheet("color: #64748b; font-size: 8.5pt;")
        layout.addWidget(hk)

        sec_chat = QLabel("LIVE TRANSCRIPT & TEXT CHAT")
        sec_chat.setObjectName("section")
        layout.addWidget(sec_chat)

        transcript_view.setMaximumHeight(140)
        layout.addWidget(transcript_view)

        chat_row = QHBoxLayout()
        chat_row.addWidget(input_box, stretch=1)
        chat_row.addWidget(send_btn)
        layout.addLayout(chat_row)

        footer = QHBoxLayout()
        hide_btn = QPushButton("Hide Settings")
        hide_btn.clicked.connect(self.hide)
        quit_btn = QPushButton("Quit Spacewalk")
        quit_btn.clicked.connect(on_quit)
        footer.addWidget(hide_btn, stretch=1)
        footer.addWidget(quit_btn)
        layout.addLayout(footer)


class SpacewalkOverlay(QWidget):
    """Pure hovering transparent circular holographic orb (NO rectangular window frame).

    - State 1 (Idle): Glowing 3D cyan wireframe globe + compass ticks + orbital dots + crosshairs.
    - State 2 (Active Thinking/Talking): Spinning cyan & warm amber-gold rings + radiating neural spokes + synaptic star lattice.
    - Left-click drag to move anywhere; Right-click to open Settings & Console.
    """

    user_submitted = Signal(str)
    dry_run_toggled = Signal(bool)
    voice_toggled = Signal(bool)
    only_my_voice_toggled = Signal(bool)
    enroll_voice_requested = Signal()
    api_key_updated = Signal(str)
    resume_requested = Signal()
    step_limit_changed = Signal(int)
    spend_cap_changed = Signal(float)
    reset_session_requested = Signal()

    _voice_state_signal = Signal(bool)
    _kill_switch_signal = Signal(str)
    _activity_signal = Signal(str, str)
    _log_signal = Signal(str)
    _transcript_signal = Signal(str)
    _model_signal = Signal(str)
    _status_signal = Signal(str)
    _spend_signal = Signal(float)
    _confirm_signal = Signal(object, object, object)

    def __init__(
        self,
        *,
        kill_switch: KillSwitch | None = None,
        active_model: str = "gemini-4-live",
        spend_cap_usd: float = 5.00,
        max_steps: int = 200,
        dry_run: bool = False,
        only_my_voice: bool = False,
        on_submit: Callable[[str], None] | None = None,
    ) -> None:
        super().__init__()
        self.kill_switch = kill_switch
        self._spend_cap_usd = spend_cap_usd
        self._drag_pos: QPoint | None = None
        self._voice_enabled = False
        self._halted = False
        self._streaming_assistant_line = False

        # Animation state
        self._phase = 0.0
        self._mode = "idle"  # idle | active | halted
        self._detail = "STANDBY"
        self._energy = 0.0
        self._ambient_db = 14

        self.setWindowTitle("Spacewalk")
        if sys.platform == "darwin":
            # Avoid Qt.Tool on macOS: NSPanel defaults to hidesOnDeactivate=YES, making the orb vanish when clicking other apps
            self.setWindowFlags(
                Qt.Window | Qt.FramelessWindowHint | Qt.WindowStaysOnTopHint
            )
            self.setAttribute(Qt.WA_MacAlwaysShowToolWindow, True)
        else:
            self.setWindowFlags(
                Qt.Window | Qt.FramelessWindowHint | Qt.WindowStaysOnTopHint | Qt.Tool
            )
        self.setAttribute(Qt.WA_TranslucentBackground, True)
        self.setFixedSize(230, 230)
        self.setToolTip("Spacewalk AI — Drag to move • Right-click for Settings • 2x Ctrl for Voice")

        # Settings-dialog owned controls (preserved as attributes for seamless API & test compatibility)
        self.status_label = QLabel("Status: Idle")
        self.model_badge = QLabel(f"Model: {active_model}")
        self.spend_label = QLabel(f"$0.0000 / ${spend_cap_usd:.2f}")

        self.voice_btn = QPushButton("Voice: OFF (2x Ctrl)")
        self.voice_btn.setObjectName("voiceOffBtn")
        self.voice_btn.clicked.connect(self._handle_voice_click)

        self.stop_btn = QPushButton("STOP (Kill Switch)")
        self.stop_btn.setObjectName("stopBtn")
        self.stop_btn.clicked.connect(self._handle_stop)

        self.dry_run_checkbox = QCheckBox("Dry-Run Mode (simulate without acting)")
        self.dry_run_checkbox.setChecked(dry_run)
        self.dry_run_checkbox.toggled.connect(self.dry_run_toggled.emit)

        self.only_my_voice_checkbox = QCheckBox("Recognize Only My Voice (ignore room noise)")
        self.only_my_voice_checkbox.setChecked(only_my_voice)
        self.only_my_voice_checkbox.toggled.connect(self.only_my_voice_toggled.emit)

        self.step_limit_spin = QSpinBox()
        self.step_limit_spin.setRange(10, 2000)
        self.step_limit_spin.setSingleStep(25)
        self.step_limit_spin.setValue(max_steps)
        self.step_limit_spin.valueChanged.connect(self.step_limit_changed.emit)

        self.spend_cap_spin = QDoubleSpinBox()
        self.spend_cap_spin.setRange(0.50, 100.00)
        self.spend_cap_spin.setSingleStep(1.00)
        self.spend_cap_spin.setDecimals(2)
        self.spend_cap_spin.setValue(spend_cap_usd)
        self.spend_cap_spin.valueChanged.connect(self._handle_spend_cap_change)

        self.transcript_view = QPlainTextEdit()
        self.transcript_view.setReadOnly(True)
        self.transcript_view.setPlaceholderText("Live transcript & events...")

        self.input_box = QLineEdit()
        self.input_box.setPlaceholderText("Type an instruction...")
        self.input_box.returnPressed.connect(self._handle_submit)

        self.send_btn = QPushButton("Send")
        self.send_btn.setObjectName("primaryBtn")
        self.send_btn.clicked.connect(self._handle_submit)

        self.settings_dialog = SettingsDialog(
            status_label=self.status_label,
            model_badge=self.model_badge,
            spend_label=self.spend_label,
            voice_btn=self.voice_btn,
            stop_btn=self.stop_btn,
            dry_run_checkbox=self.dry_run_checkbox,
            only_my_voice_checkbox=self.only_my_voice_checkbox,
            step_limit_spin=self.step_limit_spin,
            spend_cap_spin=self.spend_cap_spin,
            on_reset_session=self.reset_session_requested.emit,
            transcript_view=self.transcript_view,
            input_box=self.input_box,
            send_btn=self.send_btn,
            on_set_api_key=self._handle_set_api_key,
            on_enroll_voice=self.enroll_voice_requested.emit,
            on_quit=self._handle_quit,
            kill_switch_hotkey=kill_switch.hotkey if kill_switch else "Ctrl+Alt+Shift+K",
            parent=self,
        )

        # Compatibility shim so service.py telemetry calls work seamlessly
        self.hud = self

        # 30 FPS holographic orb animation timer
        self._anim_timer = QTimer(self)
        self._anim_timer.timeout.connect(self._tick)
        self._anim_timer.start(33)

        # Connect thread-safe signals
        self._voice_state_signal.connect(self._apply_voice_ui)
        self._kill_switch_signal.connect(self._apply_kill_switch_ui)
        self._activity_signal.connect(self._apply_activity_ui)
        self._log_signal.connect(self.append_log)
        self._transcript_signal.connect(self.append_transcript)
        self._model_signal.connect(self.set_active_model)
        self._status_signal.connect(self.set_status)
        self._spend_signal.connect(self.set_spend)
        self._confirm_signal.connect(self._run_confirm_on_ui_thread)

        if on_submit is not None:
            self.user_submitted.connect(on_submit)

    def showEvent(self, event) -> None:
        super().showEvent(event)
        if sys.platform == "darwin":
            try:
                from AppKit import (  # type: ignore[import-untyped]
                    NSApp,
                    NSFloatingWindowLevel,
                    NSWindowCollectionBehaviorCanJoinAllSpaces,
                    NSWindowCollectionBehaviorFullScreenAuxiliary,
                )

                for ns_win in NSApp.windows() or []:
                    if ns_win.title() == self.windowTitle():
                        ns_win.setHidesOnDeactivate_(False)
                        ns_win.setLevel_(NSFloatingWindowLevel)
                        ns_win.setCollectionBehavior_(
                            NSWindowCollectionBehaviorCanJoinAllSpaces
                            | NSWindowCollectionBehaviorFullScreenAuxiliary
                        )
            except Exception:
                pass

    # --- Telemetry & Animation ---

    def set_telemetry(
        self,
        *,
        audio_status: str | None = None,
        ambient_db: int | None = None,
        model_short: str | None = None,
        energy: float | None = None,
    ) -> None:
        if ambient_db is not None:
            self._ambient_db = ambient_db
        if energy is not None:
            self._energy = max(0.0, min(1.0, energy))

    def _tick(self) -> None:
        speed = 0.085 if self._mode == "active" else 0.025
        self._phase = (self._phase + speed) % (2.0 * math.pi)
        self.update()

    # --- Custom Pure Circular Holographic Painter ---

    def paintEvent(self, _event) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        w, h = self.width(), self.height()
        cx, cy = w / 2.0, h / 2.0
        pulse = 0.5 + 0.5 * math.sin(self._phase)

        if self._mode == "halted":
            self._paint_halted(p, cx, cy, pulse)
        elif self._mode == "active":
            self._paint_active_synaptic_core(p, cx, cy, pulse)
        else:
            self._paint_idle_wireframe_globe(p, cx, cy, pulse)

    def _paint_idle_wireframe_globe(self, p: QPainter, cx: float, cy: float, pulse: float) -> None:
        """Matches reference image 1: glowing 3D cyan wireframe globe + compass ticks + orbital dots + crosshairs."""
        bright_alpha = 235 if self._voice_enabled else 165
        cyan = QColor(56, 210, 255, bright_alpha)
        cyan_soft = QColor(56, 189, 248, int(bright_alpha * 0.52))
        cyan_faint = QColor(56, 189, 248, int(bright_alpha * 0.28))

        r_globe = 52.0 + (2.0 * pulse if self._voice_enabled else 0.8 * pulse)

        # Soft circular dark-navy translucent aura so it pops cleanly over light OR dark apps
        aura = QRadialGradient(cx, cy, 108.0)
        aura.setColorAt(0.0, QColor(34, 211, 238, 120 if self._voice_enabled else 70))
        aura.setColorAt(0.45, QColor(8, 28, 52, 165))
        aura.setColorAt(0.78, QColor(5, 16, 32, 95))
        aura.setColorAt(1.0, QColor(0, 0, 0, 0))
        p.setPen(Qt.NoPen)
        p.setBrush(aura)
        p.drawEllipse(QPointF(cx, cy), 108.0, 108.0)

        # Outer dashed orbital ring
        p.setBrush(Qt.NoBrush)
        p.setPen(QPen(cyan_faint, 1.1, Qt.DashLine))
        p.drawEllipse(QPointF(cx, cy), 84.0, 84.0)

        # 4 glowing cyan orbital anchor dots (45, 135, 225, 315 deg)
        for deg in (45, 135, 225, 315):
            rad = math.radians(deg) + self._phase * 0.15
            dx = cx + 84.0 * math.cos(rad)
            dy = cy + 84.0 * math.sin(rad)
            p.setPen(Qt.NoPen)
            p.setBrush(QColor(125, 249, 255, bright_alpha))
            p.drawEllipse(QPointF(dx, dy), 3.0, 3.0)

        # Left & right precision crosshair ticks (+ -)
        p.setPen(QPen(cyan_soft, 1.2))
        for side in (-1, 1):
            px = cx + side * 95.0
            p.drawLine(QPointF(px - 5, cy), QPointF(px + 5, cy))
            p.drawLine(QPointF(px, cy - 5), QPointF(px, cy + 5))
            p.drawLine(QPointF(cx + side * 74, cy), QPointF(cx + side * 82, cy))

        # Precision compass tick ring (72 ticks)
        p.setBrush(Qt.NoBrush)
        rot = self._phase * 0.2
        for i in range(72):
            ang = rot + (2.0 * math.pi * i / 72.0)
            r1 = 64.0
            r2 = 71.5 if i % 6 == 0 else 68.0
            p.setPen(QPen(cyan if i % 6 == 0 else cyan_soft, 1.2 if i % 6 == 0 else 0.7))
            p.drawLine(
                QPointF(cx + r1 * math.cos(ang), cy + r1 * math.sin(ang)),
                QPointF(cx + r2 * math.cos(ang), cy + r2 * math.sin(ang)),
            )

        # 3D Wireframe Globe: outer rim
        p.setPen(QPen(cyan, 1.8))
        p.drawEllipse(QPointF(cx, cy), r_globe, r_globe)

        # Wireframe longitude meridian ellipses (gently rotating)
        p.setPen(QPen(cyan_soft, 0.95))
        for k in range(5):
            ang = (self._phase * 0.4 + k * math.pi / 5.0) % math.pi
            rx = max(3.0, abs(math.cos(ang)) * r_globe)
            p.drawEllipse(QPointF(cx, cy), rx, r_globe)

        # Wireframe latitude horizontal ellipses
        for frac in (-0.58, -0.28, 0.0, 0.28, 0.58):
            ly = cy + frac * r_globe
            half_w = math.sqrt(max(0.0, 1.0 - frac * frac)) * r_globe
            p.drawEllipse(QPointF(cx, ly), half_w, max(2.0, half_w * 0.18))

        # Inner concentric dashed rings
        p.setPen(QPen(cyan, 1.0, Qt.DashLine))
        p.drawEllipse(QPointF(cx, cy), r_globe * 0.68, r_globe * 0.68)
        p.drawEllipse(QPointF(cx, cy), r_globe * 0.42, r_globe * 0.42)

        # Center bright core star
        core = QRadialGradient(cx, cy, 18.0)
        core.setColorAt(0.0, QColor(224, 249, 255, 220))
        core.setColorAt(1.0, QColor(56, 189, 248, 0))
        p.setPen(Qt.NoPen)
        p.setBrush(core)
        p.drawEllipse(QPointF(cx, cy), 18.0, 18.0)

    def _paint_active_synaptic_core(self, p: QPainter, cx: float, cy: float, pulse: float) -> None:
        """Matches reference image 2: energized cyan & amber-gold rings + radiating spokes + synaptic lattice."""
        cyan = QColor(56, 224, 255, 240)
        cyan_dim = QColor(56, 189, 248, 130)
        gold = QColor(251, 191, 36, 235)
        gold_dim = QColor(245, 158, 11, 140)

        # Energetic cyan/gold radial aura
        aura = QRadialGradient(cx, cy, 110.0)
        aura.setColorAt(0.0, QColor(56, 224, 255, 135))
        aura.setColorAt(0.40, QColor(251, 191, 36, 55))
        aura.setColorAt(0.75, QColor(6, 18, 36, 130))
        aura.setColorAt(1.0, QColor(0, 0, 0, 0))
        p.setPen(Qt.NoPen)
        p.setBrush(aura)
        p.drawEllipse(QPointF(cx, cy), 110.0, 110.0)

        # 8 Radiating neural spokes with glowing cyan/gold satellite tips
        for i in range(8):
            ang = self._phase * 0.35 + (2.0 * math.pi * i / 8.0)
            is_gold = (i % 3 == 1)
            r_in = 60.0
            r_out = 96.0 + (6.0 * math.sin(self._phase * 2.0 + i))
            p1 = QPointF(cx + r_in * math.cos(ang), cy + r_in * math.sin(ang))
            p2 = QPointF(cx + r_out * math.cos(ang), cy + r_out * math.sin(ang))
            p.setPen(QPen(gold if is_gold else cyan, 1.3))
            p.drawLine(p1, p2)
            p.setPen(Qt.NoPen)
            p.setBrush(gold if is_gold else QColor(125, 249, 255))
            p.drawEllipse(p2, 3.2, 3.2)

        # Counter-rotating segmented outer & inner arcs (cyan + gold)
        p.setBrush(Qt.NoBrush)
        deg_rot = int(math.degrees(self._phase))
        p.setPen(QPen(cyan, 2.2))
        p.drawArc(QRectF(cx - 76, cy - 76, 152, 152), deg_rot * 16, 110 * 16)
        p.drawArc(QRectF(cx - 76, cy - 76, 152, 152), (deg_rot + 180) * 16, 110 * 16)

        p.setPen(QPen(gold, 2.0))
        p.drawArc(QRectF(cx - 64, cy - 64, 128, 128), (-deg_rot * 2) * 16, 95 * 16)
        p.drawArc(QRectF(cx - 64, cy - 64, 128, 128), (-deg_rot * 2 + 180) * 16, 95 * 16)

        # Fine tick ring
        for i in range(60):
            ang = -self._phase * 0.6 + (2.0 * math.pi * i / 60.0)
            p.setPen(QPen(gold_dim if i % 5 == 0 else cyan_dim, 1.0))
            p.drawLine(
                QPointF(cx + 68 * math.cos(ang), cy + 68 * math.sin(ang)),
                QPointF(cx + 72 * math.cos(ang), cy + 72 * math.sin(ang)),
            )

        # Interconnected geometric synaptic star-lattice
        node_count = 10
        nodes: list[tuple[QPointF, bool]] = []
        for i in range(node_count):
            ang = self._phase * 0.9 + (2.0 * math.pi * i / node_count)
            rad = 45.0 + 7.0 * math.sin(self._phase * 2.2 + i * 1.1)
            nodes.append((QPointF(cx + rad * math.cos(ang), cy + rad * math.sin(ang)), i % 3 == 0))

        for i in range(node_count):
            pt1, g1 = nodes[i]
            for hop in (1, 3, 4):
                pt2, g2 = nodes[(i + hop) % node_count]
                p.setPen(QPen(gold_dim if (g1 or g2) else cyan_dim, 1.15))
                p.drawLine(pt1, pt2)

        for pt, is_gold in nodes:
            p.setPen(Qt.NoPen)
            p.setBrush(gold if is_gold else QColor(165, 243, 252))
            p.drawEllipse(pt, 3.3, 3.3)

        # Bright inner core ring
        core_r = 21.0 + 2.5 * pulse
        p.setBrush(QColor(8, 24, 44, 190))
        p.setPen(QPen(QColor(186, 230, 253), 2.2))
        p.drawEllipse(QPointF(cx, cy), core_r, core_r)

    def _paint_halted(self, p: QPainter, cx: float, cy: float, pulse: float) -> None:
        aura = QRadialGradient(cx, cy, 95.0)
        aura.setColorAt(0.0, QColor(239, 68, 68, 120))
        aura.setColorAt(0.7, QColor(40, 8, 12, 140))
        aura.setColorAt(1.0, QColor(0, 0, 0, 0))
        p.setPen(Qt.NoPen)
        p.setBrush(aura)
        p.drawEllipse(QPointF(cx, cy), 95.0, 95.0)

        p.setBrush(Qt.NoBrush)
        p.setPen(QPen(QColor(248, 113, 113, 230), 2.5))
        p.drawEllipse(QPointF(cx, cy), 56.0 + 4.0 * pulse, 56.0 + 4.0 * pulse)
        p.setPen(QPen(QColor(252, 165, 165, 180), 1.4, Qt.DashLine))
        p.drawEllipse(QPointF(cx, cy), 72.0, 72.0)

    # --- Mouse Interactions: Left-Drag to Move, Right-Click for Settings ---

    def mousePressEvent(self, event) -> None:
        if event.button() == Qt.RightButton:
            self._open_settings()
            event.accept()
            return
        if event.button() == Qt.LeftButton:
            self._drag_pos = event.globalPosition().toPoint() - self.frameGeometry().topLeft()
            event.accept()

    def mouseMoveEvent(self, event) -> None:
        if self._drag_pos is not None and event.buttons() & Qt.LeftButton:
            self.move(event.globalPosition().toPoint() - self._drag_pos)
            event.accept()

    def mouseReleaseEvent(self, event) -> None:
        self._drag_pos = None
        super().mouseReleaseEvent(event)

    def _open_settings(self) -> None:
        self.settings_dialog.show()
        self.settings_dialog.raise_()
        self.settings_dialog.activateWindow()

    def _handle_quit(self) -> None:
        from PySide6.QtWidgets import QApplication

        self.settings_dialog.close()
        self.close()
        app = QApplication.instance()
        if app is not None:
            app.quit()

    def _handle_submit(self) -> None:
        text = self.input_box.text().strip()
        if not text:
            return
        self.input_box.clear()
        self.append_log(f"You: {text}")
        self.user_submitted.emit(text)

    def _handle_voice_click(self) -> None:
        self.voice_toggled.emit(not self._voice_enabled)

    def _handle_spend_cap_change(self, new_cap: float) -> None:
        self._spend_cap_usd = new_cap
        self.spend_cap_changed.emit(new_cap)

    def _handle_set_api_key(self) -> None:
        cred_store_name = "macOS Keychain" if sys.platform == "darwin" else "Windows Credential Manager"
        key, ok = QInputDialog.getText(
            self,
            "Spacewalk — Gemini API Key",
            f"Enter Gemini API key (saved securely in {cred_store_name}):",
            QLineEdit.Password,
        )
        if ok and key.strip():
            self.api_key_updated.emit(key.strip())

    # --- Thread-Safe Signal Helpers ---

    def append_log_safe(self, line: str) -> None:
        self._log_signal.emit(line)

    def append_transcript_safe(self, text: str) -> None:
        self._transcript_signal.emit(text)

    def set_active_model_safe(self, model_name: str) -> None:
        self._model_signal.emit(model_name)

    def set_status_safe(self, status_text: str) -> None:
        self._status_signal.emit(status_text)

    def set_spend_safe(self, session_spend_usd: float) -> None:
        self._spend_signal.emit(session_spend_usd)

    def set_activity_safe(self, mode: str, detail: str = "") -> None:
        self._activity_signal.emit(mode, detail)

    def _apply_activity_ui(self, mode: str, detail: str) -> None:
        if not self._halted:
            self._mode = mode
            if detail:
                self._detail = detail
            self.update()

    def _run_confirm_on_ui_thread(
        self, decision: PolicyDecision, result_box: list[bool], done_evt: threading.Event
    ) -> None:
        try:
            result_box.append(self.request_confirmation(decision))
        finally:
            done_evt.set()

    def request_confirmation_threadsafe(self, decision: PolicyDecision) -> bool:
        done = threading.Event()
        result_box: list[bool] = []
        self._confirm_signal.emit(decision, result_box, done)
        done.wait()
        return bool(result_box and result_box[0])

    def notify_voice_state(self, enabled: bool) -> None:
        self._voice_state_signal.emit(enabled)

    def _apply_voice_ui(self, enabled: bool) -> None:
        self._voice_enabled = enabled
        if enabled:
            self.voice_btn.setText("Voice: ON (2x Ctrl)")
            self.voice_btn.setObjectName("voiceOnBtn")
            self.append_log("● Voice ON (2x Ctrl to mute)")
        else:
            self.voice_btn.setText("Voice: OFF (2x Ctrl)")
            self.voice_btn.setObjectName("voiceOffBtn")
            if not self._halted:
                self._mode = "idle"
            self.append_log("○ Voice muted")
        self.voice_btn.style().unpolish(self.voice_btn)
        self.voice_btn.style().polish(self.voice_btn)
        self.update()

    def notify_kill_switch(self, reason: str) -> None:
        self._kill_switch_signal.emit(reason)

    def _apply_kill_switch_ui(self, reason: str) -> None:
        self._halted = True
        self._mode = "halted"
        self.stop_btn.setText("▶ Resume Spacewalk")
        self.stop_btn.setObjectName("resumeBtn")
        self.stop_btn.style().unpolish(self.stop_btn)
        self.stop_btn.style().polish(self.stop_btn)
        self.set_status("HALTED (Kill Switch)")
        self.append_log(f"[KILL SWITCH] Halted ({reason}). Right-click orb -> Resume.")
        self.update()

    def _handle_stop(self) -> None:
        if self._halted:
            self._halted = False
            self._mode = "idle"
            if self.kill_switch is not None:
                self.kill_switch.reset()
            self.stop_btn.setText("STOP (Kill Switch)")
            self.stop_btn.setObjectName("stopBtn")
            self.stop_btn.style().unpolish(self.stop_btn)
            self.stop_btn.style().polish(self.stop_btn)
            self.set_status("Resumed")
            self.append_log("[RESUMED] Spacewalk active again.")
            self.resume_requested.emit()
            self.update()
            return

        if self.kill_switch is not None:
            self.kill_switch.trigger("ui_stop_button")
        self._apply_kill_switch_ui("ui_stop_button")

    def set_active_model(self, model_name: str) -> None:
        self.model_badge.setText(f"Model: {model_name}")

    def set_status(self, status_text: str) -> None:
        self.status_label.setText(f"Status: {status_text}")

    def set_spend(self, session_spend_usd: float) -> None:
        self.spend_label.setText(f"${session_spend_usd:.4f} / ${self._spend_cap_usd:.2f}")

    def append_transcript(self, text: str) -> None:
        if not text:
            return
        cursor = self.transcript_view.textCursor()
        cursor.movePosition(cursor.MoveOperation.End)
        if not self._streaming_assistant_line:
            if self.transcript_view.toPlainText():
                cursor.insertText("\n")
            cursor.insertText("Spacewalk: ")
            self._streaming_assistant_line = True
        cursor.insertText(text)
        self.transcript_view.setTextCursor(cursor)
        self.transcript_view.ensureCursorVisible()

    def append_log(self, line: str) -> None:
        self._streaming_assistant_line = False
        self.transcript_view.appendPlainText(line)

    def request_confirmation(self, decision: PolicyDecision) -> bool:
        dialog = ConfirmationDialog(decision, parent=self)
        return dialog.exec() == QDialog.Accepted


class MockDesktopTestWindow(QWidget):
    """Isolated local PySide6 test window for safe Windows UI Automation testing."""

    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("Spacewalk Mock Test Window")
        self.resize(380, 220)

        layout = QVBoxLayout(self)

        self.status_label = QLabel("Status: Ready")
        self.status_label.setObjectName("mock_status_label")
        self.status_label.setAccessibleName("Mock Status Label")
        layout.addWidget(self.status_label)

        self.name_input = QLineEdit()
        self.name_input.setObjectName("mock_name_input")
        self.name_input.setAccessibleName("Mock Name Input")
        self.name_input.setPlaceholderText("Enter a test note...")
        layout.addWidget(self.name_input)

        self.password_input = QLineEdit()
        self.password_input.setObjectName("mock_password_input")
        self.password_input.setAccessibleName("Mock Password Input")
        self.password_input.setEchoMode(QLineEdit.Password)
        self.password_input.setPlaceholderText("Password (must be blocked by policy)")
        layout.addWidget(self.password_input)

        btn_row = QHBoxLayout()
        self.apply_btn = QPushButton("Apply Note")
        self.apply_btn.setObjectName("mock_apply_btn")
        self.apply_btn.setAccessibleName("Apply Note")
        self.apply_btn.clicked.connect(self._on_apply)

        self.delete_btn = QPushButton("Delete Record")
        self.delete_btn.setObjectName("mock_delete_btn")
        self.delete_btn.setAccessibleName("Delete Record")
        self.delete_btn.clicked.connect(self._on_delete)

        btn_row.addWidget(self.apply_btn)
        btn_row.addWidget(self.delete_btn)
        layout.addLayout(btn_row)

    def _on_apply(self) -> None:
        self.status_label.setText(f"Status: Applied '{self.name_input.text()}'")

    def _on_delete(self) -> None:
        self.status_label.setText("Status: Deleted")
