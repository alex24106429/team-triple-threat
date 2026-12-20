"""PyQt6 tray window, status card and alert feed for Kestrel."""

from __future__ import annotations

import sys
import time
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable

from PyQt6.QtCore import QTimer, Qt, pyqtSignal, pyqtSlot
from PyQt6.QtGui import QAction, QFont, QGuiApplication, QIcon
from PyQt6.QtWidgets import (
    QApplication,
    QDialog,
    QDialogButtonBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QMenu,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QStackedWidget,
    QStyle,
    QStyleFactory,
    QSystemTrayIcon,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from .client import PipeClient
from .models import (
    AlertFeedModel,
    AlertItem,
    Problem,
    ServiceState,
)
from .render import (
    detail_fields,
    event_type_name,
    format_alert_text,
    local_timestamp,
)
from .settings import Preferences, ScheduledTaskAutostart
from .settings_dialog import SettingsDialog

ACCENT_RED = "#c50f1f"
ACCENT_AMBER = "#ca5010"
ACCENT_GREEN = "#107c10"
SEVERITY_COLORS = {
    "critical": ACCENT_RED,
    "high": "#d83b01",
}


def _windows_build_number() -> int | None:
    if sys.platform != "win32":
        return None
    try:
        return sys.getwindowsversion().build
    except (AttributeError, OSError):
        return None


def choose_style_name() -> str | None:
    """Return the preferred available Qt style on this machine."""

    keys = {key.lower(): key for key in QStyleFactory.keys()}
    build = _windows_build_number()
    if build is not None and build >= 22000:
        names = ("windows11", "windowsvista")
    else:
        names = ("windowsvista", "windows11")
    for name in names:
        if name in keys:
            return keys[name]
    return None


def _assets_dir() -> Path:
    return Path(__file__).resolve().parent / "assets"


@lru_cache(maxsize=None)
def load_application_icon() -> QIcon:
    """Load the Kestrel application icon from source or package data."""

    icon = QIcon()
    for name in ("kestrel.ico", "kestrel.png"):
        path = _assets_dir() / name
        if path.is_file():
            icon.addFile(str(path))
    return icon


@lru_cache(maxsize=None)
def load_tray_icon(state: str) -> QIcon:
    """Load a tray-state icon (``ok``, ``loading``, ``alert`` or ``error``)."""

    state = str(state or "ok").casefold()
    state = {
        "idle": "ok",
        "running": "ok",
        "protected": "ok",
        "connecting": "loading",
        "discovering": "loading",
        "unread": "alert",
        "warning": "alert",
        "disconnected": "error",
        "stopped": "error",
        "service_error": "error",
    }.get(state, state)
    if state not in {"ok", "loading", "alert", "error"}:
        state = "ok"
    path = _assets_dir() / f"tray_{state}.png"
    if path.is_file():
        return QIcon(str(path))
    return load_application_icon()


def _format_count(value: int) -> str:
    return f"{int(value):,}"


def _tooltip_time(alert: AlertItem) -> str:
    stamp = local_timestamp(alert.timestamp)
    host = alert.event.computer or "this host"
    if stamp:
        return f"{stamp} (local) · {host}"
    return host


class ProblemDetailsDialog(QDialog):
    """Read-only details for a service warning/error."""

    def __init__(self, problem: Problem, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Problem details")
        self.resize(680, 420)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 12)
        layout.setSpacing(10)

        title = QLabel(problem.title)
        title_font = QFont(self.font())
        title_font.setBold(True)
        title.setFont(title_font)
        title.setWordWrap(True)
        layout.addWidget(title)

        message = QLabel(problem.message)
        message.setWordWrap(True)
        message.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        layout.addWidget(message)

        self.title_label = title
        self.message_label = message
        details = QPlainTextEdit(problem.details or "(no additional details)")
        details.setReadOnly(True)
        details.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
        self.details_view = details
        layout.addWidget(details, 1)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.accept)
        buttons.accepted.connect(self.accept)
        layout.addWidget(buttons)


class StatusCard(QFrame):
    """Compact status header mapping IPC state to a colour + headline."""

    retry_requested = pyqtSignal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("statusCard")
        self.setFrameShape(QFrame.Shape.StyledPanel)
        self.setMinimumHeight(76)
        self.setMaximumHeight(96)
        self.kind = "disconnected"
        self._display_state = "disconnected"
        self.accent = ACCENT_RED
        self._accent_color = ACCENT_RED
        self._problem: Problem | None = None
        self._details_text = ""
        self._details_dialog: ProblemDetailsDialog | None = None
        self._retry_callback = None

        layout = QHBoxLayout(self)
        layout.setContentsMargins(10, 9, 10, 9)
        layout.setSpacing(10)

        self._accent_strip = QFrame(self)
        self._accent_strip.setFixedWidth(4)
        self._accent_strip.setStyleSheet(
            f"background: {self._accent_color}; border-radius: 2px;"
        )
        layout.addWidget(self._accent_strip)

        content = QVBoxLayout()
        content.setSpacing(3)
        self.headline_label = QLabel("Not connected")
        headline_font = QFont(self.font())
        headline_font.setBold(True)
        headline_font.setPointSize(max(11, headline_font.pointSize() + 2))
        self.headline_label.setFont(headline_font)
        self.headline_label.setWordWrap(True)
        content.addWidget(self.headline_label)

        self.subtitle_label = QLabel("Service isn't running")
        self.subtitle_label.setWordWrap(True)
        self.subtitle_label.setSizePolicy(
            QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred
        )
        self.subtitle_label.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        content.addWidget(self.subtitle_label)

        self.progress_bar = QProgressBar(self)
        self.progress_bar.setFixedHeight(7)
        self.progress_bar.setTextVisible(False)
        self.progress_bar.setRange(0, 0)
        self.progress_bar.hide()
        content.addWidget(self.progress_bar)
        layout.addLayout(content, 1)

        actions = QVBoxLayout()
        actions.setSpacing(4)
        self.retry_button = QPushButton("Retry", self)
        self.retry_button.setAutoDefault(False)
        self.retry_button.clicked.connect(self._retry_clicked)
        actions.addWidget(self.retry_button)

        self.details_button = QPushButton("Details…", self)
        self.details_button.setFlat(True)
        self.details_button.clicked.connect(self._show_details)
        actions.addWidget(self.details_button)
        actions.addStretch(1)
        layout.addLayout(actions)

        # Conventional private aliases used by tests and older code.
        self._headline = self.headline_label
        self._subtitle = self.subtitle_label
        self._title = self.headline_label
        self._detail = self.subtitle_label
        self._progress = self.progress_bar
        self._retry_button = self.retry_button
        self._details_button = self.details_button
        # Kept for compatibility with the developer GUI's banner API; Kestrel's
        # status card does not show a dismiss control.
        self._dismiss_button = QToolButton(self)
        self._dismiss_button.hide()
        self._dismiss_button.clicked.connect(self.hide_banner)

        self.update_state(ServiceState())

    def _set_accent(self, color: str) -> None:
        self.accent = color
        self._accent_color = color
        self._accent_strip.setStyleSheet(
            f"background: {color}; border-radius: 2px;"
        )

    @property
    def state(self) -> str:
        return self._display_state

    @property
    def display_state(self) -> str:
        return self._display_state

    @property
    def headline(self) -> str:
        return self.headline_label.text()

    @property
    def subtitle(self) -> str:
        return self.subtitle_label.text()

    def update_state(self, service: ServiceState | str) -> None:
        if isinstance(service, str):
            state = service.casefold()
            if state == "disconnected":
                service = ServiceState()
            else:
                service = ServiceState(
                    connection="connected",
                    state=state,
                )
        display = service.display_state
        self._display_state = display
        self.kind = "warning" if display == "running_warning" else display
        self._details_text = ""
        self._problem = None
        self._retry_callback = None
        self.subtitle_label.setToolTip("")
        self.retry_button.hide()
        self.details_button.hide()
        self.progress_bar.hide()

        if display == "disconnected":
            self._set_accent(ACCENT_RED)
            self.headline_label.setText("Not connected")
            self.subtitle_label.setText(
                service.reason or "Service isn't running"
            )
            problem = Problem(
                "Not connected",
                service.reason or "Service isn't running",
                service.reason_details,
            )
            self._set_problem(problem)
            self.retry_button.show()
        elif display == "connecting":
            self._set_accent(ACCENT_AMBER)
            self.headline_label.setText("Connecting…")
            self.subtitle_label.setText("Waiting for sigmatch service")
            self.progress_bar.setRange(0, 0)
            self.progress_bar.show()
        elif display == "loading":
            self._set_accent(ACCENT_AMBER)
            self.headline_label.setText("Starting protection…")
            if service.state == "discovering":
                self.subtitle_label.setText("Scanning for rule files…")
                self.progress_bar.setRange(0, 0)
            elif service.progress_total > 0:
                self.subtitle_label.setText(
                    "Loading rules ("
                    f"{_format_count(service.progress_current)} / "
                    f"{_format_count(service.progress_total)})"
                )
                self.progress_bar.setRange(0, service.progress_total)
                self.progress_bar.setValue(
                    max(0, min(service.progress_current, service.progress_total))
                )
            else:
                self.subtitle_label.setText("Loading rules…")
                self.progress_bar.setRange(0, 0)
            self.progress_bar.show()
        elif display == "running":
            self._set_accent(ACCENT_GREEN)
            self.headline_label.setText("Protected")
            rules = _format_count(service.rules_count)
            self.subtitle_label.setText(
                f"Monitoring live activity · {rules} rules"
                if service.rules_count
                else "Monitoring live activity"
            )
        elif display == "running_warning":
            self._set_accent(ACCENT_AMBER)
            self.headline_label.setText("Protected (with warnings)")
            problem = service.warning or Problem(
                "Protected with warnings",
                "Rules loaded with warnings.",
            )
            self.subtitle_label.setText(problem.title)
            self._set_problem(problem, always_show=True)
        elif display == "stopped":
            self._set_accent(ACCENT_RED)
            self.headline_label.setText("Monitoring stopped")
            problem = service.error or Problem(
                "Monitoring stopped",
                "The service stopped monitoring. Click Retry to restart it.",
            )
            self.subtitle_label.setText(problem.message or problem.title)
            self._set_problem(problem, always_show=True)
            self.retry_button.show()
        else:  # error
            self._set_accent(ACCENT_RED)
            self.headline_label.setText("Monitoring stopped")
            problem = service.error or Problem(
                "Monitoring stopped",
                "The sigmatch service reported an error.",
            )
            self.subtitle_label.setText(problem.message or problem.title)
            self._set_problem(problem, always_show=True)
            self.retry_button.show()

    set_state = update_state

    def _retry_clicked(self) -> None:
        callback, self._retry_callback = self._retry_callback, None
        if callback is not None:
            self.hide_banner()
            callback()
        else:
            self.retry_requested.emit()

    def show_loading(
        self,
        title: str,
        detail: str,
        current: int | None = None,
        total: int | None = None,
        *,
        tooltip: str = "",
    ) -> None:
        """Compatibility helper for callers that prefer explicit banners."""

        self._display_state = "loading"
        self.kind = "loading"
        self._retry_callback = None
        self._problem = None
        self._details_text = ""
        self._set_accent(ACCENT_AMBER)
        self.headline_label.setText(title)
        self.subtitle_label.setText(detail)
        self.subtitle_label.setToolTip(tooltip)
        self.retry_button.hide()
        self.details_button.hide()
        if current is None or total is None or total <= 0:
            self.progress_bar.setRange(0, 0)
        else:
            self.progress_bar.setRange(0, max(1, total))
            self.progress_bar.setValue(max(0, min(current, total)))
        self.progress_bar.show()

    def show_warning(
        self,
        problem: Problem,
        *,
        timeout_ms: int = 10_000,
        retry: Callable[[], None] | None = None,
    ) -> None:
        self._display_state = "running_warning"
        self.kind = "warning"
        self._retry_callback = retry
        self._set_accent(ACCENT_AMBER)
        self.headline_label.setText(problem.title)
        self.subtitle_label.setText(problem.message)
        self.progress_bar.hide()
        self._set_problem(problem, always_show=True)
        self.retry_button.setVisible(retry is not None)

    def show_error(
        self,
        problem: Problem,
        *,
        retry: Callable[[], None] | None = None,
    ) -> None:
        self._display_state = "error"
        self.kind = "error"
        self._retry_callback = retry
        self._set_accent(ACCENT_RED)
        self.headline_label.setText(problem.title)
        self.subtitle_label.setText(problem.message)
        self.progress_bar.hide()
        self._set_problem(problem, always_show=True)
        self.retry_button.setVisible(retry is not None)

    def hide_banner(self) -> None:
        self._display_state = ""
        self.kind = ""
        self._retry_callback = None
        self.retry_button.hide()
        self.details_button.hide()
        self.progress_bar.hide()

    def _set_problem(self, problem: Problem, *, always_show: bool = False) -> None:
        self._problem = problem
        self._details_text = problem.details
        self.subtitle_label.setToolTip(problem.details)
        self.details_button.setVisible(always_show or bool(problem.details))

    def _show_details(self) -> None:
        problem = self._problem or Problem(
            "Problem details",
            self.subtitle_label.text(),
            self._details_text,
        )
        if self._details_dialog is not None:
            self._details_dialog.close()
        dialog = ProblemDetailsDialog(problem, self.window())
        self._details_dialog = dialog
        dialog.show()
        dialog.raise_()
        dialog.activateWindow()

    @property
    def problem(self) -> Problem | None:
        return self._problem


class AlertCard(QFrame):
    """One collapsible high/critical alert."""

    dismissed = pyqtSignal(object)

    def __init__(self, alert: AlertItem, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.alert = alert
        self._expanded = False
        self.setObjectName("alertCard")
        self.setFrameShape(QFrame.Shape.StyledPanel)
        self.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Maximum
        )

        layout = QVBoxLayout(self)
        layout.setContentsMargins(9, 7, 9, 7)
        layout.setSpacing(5)

        header = QHBoxLayout()
        header.setSpacing(6)
        self.severity_label = QLabel(alert.severity.upper(), self)
        self.severity_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        severity_color = SEVERITY_COLORS.get(alert.severity, ACCENT_RED)
        self.severity_label.setStyleSheet(
            "QLabel {"
            f"background: {severity_color}; color: white;"
            "border-radius: 7px; padding: 1px 6px; font-weight: 700;"
            "font-size: 9px;"
            "}"
        )
        header.addWidget(self.severity_label, 0, Qt.AlignmentFlag.AlignTop)

        self.title_label = QLabel(alert.title, self)
        title_font = QFont(self.font())
        title_font.setBold(True)
        self.title_label.setFont(title_font)
        self.title_label.setWordWrap(True)
        self.title_label.setToolTip(alert.title)
        header.addWidget(self.title_label, 1)

        self.more_label = QLabel(f"+{alert.rule_count - 1} more", self)
        if alert.rule_count > 1:
            self.more_label.setStyleSheet(
                "QLabel { background: #e8e8e8; color: #333;"
                "border-radius: 7px; padding: 1px 5px; font-size: 9px; }"
            )
            header.addWidget(self.more_label, 0, Qt.AlignmentFlag.AlignTop)
        else:
            self.more_label.hide()

        self.time_label = QLabel(self._time_text(), self)
        self.time_label.setToolTip(_tooltip_time(alert))
        self.time_label.setStyleSheet("QLabel { color: #666; font-size: 10px; }")
        header.addWidget(self.time_label, 0, Qt.AlignmentFlag.AlignTop)

        self.expand_button = QToolButton(self)
        self.expand_button.setText("▸")
        self.expand_button.setAutoRaise(True)
        self.expand_button.setToolTip("Show details")
        self.expand_button.setCheckable(True)
        self.expand_button.toggled.connect(self.set_expanded)
        header.addWidget(self.expand_button, 0, Qt.AlignmentFlag.AlignTop)

        self.dismiss_button = QToolButton(self)
        self.dismiss_button.setText("×")
        self.dismiss_button.setAutoRaise(True)
        self.dismiss_button.setToolTip("Dismiss this alert")
        self.dismiss_button.clicked.connect(self._dismiss)
        header.addWidget(self.dismiss_button, 0, Qt.AlignmentFlag.AlignTop)
        layout.addLayout(header)

        self.summary_label = QLabel(
            f"{event_type_name(alert.event.event_id)} · {alert.summary}", self
        )
        self.summary_label.setWordWrap(True)
        self.summary_label.setStyleSheet("QLabel { color: #444; }")
        self.summary_label.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        layout.addWidget(self.summary_label)

        self.details_widget = QWidget(self)
        details_layout = QVBoxLayout(self.details_widget)
        details_layout.setContentsMargins(2, 2, 2, 0)
        details_layout.setSpacing(5)

        rule = alert.primary_rule
        self.description_label = None
        if rule is not None and rule.description:
            description = QLabel(rule.description, self.details_widget)
            description.setWordWrap(True)
            description.setTextInteractionFlags(
                Qt.TextInteractionFlag.TextSelectableByMouse
            )
            self.description_label = description
            details_layout.addWidget(description)

        self.also_label = None
        if alert.rule_count > 1:
            other_rules = ", ".join(rule.title for rule in alert.rules[1:])
            also = QLabel(f"Also matched: {other_rules}", self.details_widget)
            also.setWordWrap(True)
            also.setStyleSheet("QLabel { color: #666; font-size: 10px; }")
            self.also_label = also
            details_layout.addWidget(also)

        fields = detail_fields(alert.event)
        self.fields = fields
        if fields:
            grid = QGridLayout()
            grid.setContentsMargins(0, 2, 0, 0)
            grid.setHorizontalSpacing(8)
            grid.setVerticalSpacing(2)
            for row, (name, value) in enumerate(fields):
                key_label = QLabel(name, self.details_widget)
                key_font = QFont(self.font())
                key_font.setBold(True)
                key_label.setFont(key_font)
                key_label.setStyleSheet("QLabel { color: #555; font-size: 10px; }")
                key_label.setAlignment(
                    Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignTop
                )
                value_label = QLabel(value, self.details_widget)
                value_label.setWordWrap(True)
                value_label.setTextInteractionFlags(
                    Qt.TextInteractionFlag.TextSelectableByMouse
                )
                value_label.setStyleSheet("QLabel { font-size: 10px; }")
                grid.addWidget(key_label, row, 0)
                grid.addWidget(value_label, row, 1)
            grid.setColumnStretch(1, 1)
            details_layout.addLayout(grid)

        footer = QHBoxLayout()
        footer.setContentsMargins(0, 2, 0, 0)
        self.copy_button = QPushButton("Copy details", self.details_widget)
        self.copy_button.setFlat(True)
        self.copy_button.clicked.connect(self._copy_details)
        footer.addWidget(self.copy_button)
        footer.addStretch(1)
        self.footer_dismiss_button = QPushButton("Dismiss", self.details_widget)
        self.footer_dismiss_button.setFlat(True)
        self.footer_dismiss_button.clicked.connect(self._dismiss)
        footer.addWidget(self.footer_dismiss_button)
        details_layout.addLayout(footer)

        self.details_widget.hide()
        layout.addWidget(self.details_widget)

        # Conventional private aliases.
        self._severity_label = self.severity_label
        self._title_label = self.title_label
        self._summary_label = self.summary_label
        self._time_label = self.time_label
        self._expand_button = self.expand_button
        self._dismiss_button = self.dismiss_button
        self._copy_button = self.copy_button
        self._footer_dismiss_button = self.footer_dismiss_button
        self._details = self.details_widget
        self._details_widget = self.details_widget

    def _time_text(self) -> str:
        stamp = self.alert.timestamp
        if stamp is None:
            return ""
        try:
            return stamp.astimezone().strftime("%H:%M:%S")
        except (ValueError, OSError):
            return ""

    @property
    def severity(self) -> str:
        return self.alert.severity

    @property
    def title(self) -> str:
        return self.alert.title

    @property
    def expanded(self) -> bool:
        return self._expanded

    def set_expanded(self, expanded: bool) -> None:
        expanded = bool(expanded)
        self._expanded = expanded
        self.details_widget.setVisible(expanded)
        self.expand_button.blockSignals(True)
        self.expand_button.setChecked(expanded)
        self.expand_button.blockSignals(False)
        self.expand_button.setText("▾" if expanded else "▸")
        self.expand_button.setToolTip(
            "Hide details" if expanded else "Show details"
        )

    def _dismiss(self) -> None:
        self.dismissed.emit(self.alert)

    def _copy_details(self) -> None:
        QApplication.clipboard().setText(format_alert_text(self.alert))
        self.copy_button.setText("Copied")
        QTimer.singleShot(1200, lambda: self.copy_button.setText("Copy details"))


class TrayController(QWidget):
    """Owns the Kestrel tray icon, menu and notification actions."""

    def __init__(
        self,
        window: "KestrelWindow",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.window = window
        self.setVisible(False)
        self._available = False
        self.tray: QSystemTrayIcon | None = None
        self.menu: QMenu | None = None
        self.open_action: QAction | None = None
        self.settings_action: QAction | None = None
        self.notifications_action: QAction | None = None
        self.clear_action: QAction | None = None
        self.quit_action: QAction | None = None

        try:
            self._available = QSystemTrayIcon.isSystemTrayAvailable()
            icon = load_application_icon()
            if icon.isNull():
                icon = self.style().standardIcon(
                    QStyle.StandardPixmap.SP_ComputerIcon
                )
            self.tray = QSystemTrayIcon(icon, self)
            self.menu = QMenu()
            self.open_action = self.menu.addAction("Open Kestrel")
            self.open_action.triggered.connect(window.show_window)
            self.settings_action = self.menu.addAction("Settings…")
            self.settings_action.triggered.connect(window.open_settings)
            self.clear_action = self.menu.addAction("Clear alerts")
            self.clear_action.triggered.connect(window.clear_alerts)
            self.menu.addSeparator()
            self.quit_action = self.menu.addAction("Quit Kestrel")
            self.quit_action.triggered.connect(window.quit)
            self.tray.setContextMenu(self.menu)
            self.tray.activated.connect(self._activated)
            self.tray.messageClicked.connect(window._notification_clicked)
            if self._available:
                self.tray.show()
        except Exception:
            self.tray = None
            self.menu = None
            self._available = False

    @property
    def available(self) -> bool:
        return self._available

    def _activated(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason in (
            QSystemTrayIcon.ActivationReason.Trigger,
            QSystemTrayIcon.ActivationReason.DoubleClick,
        ):
            self.window.show_window()

    def set_notifications_enabled(self, enabled: bool) -> None:
        if self.notifications_action is None:
            return
        self.notifications_action.blockSignals(True)
        self.notifications_action.setChecked(not enabled)
        self.notifications_action.blockSignals(False)

    def update(
        self,
        state: ServiceState | None = None,
        unread_count: int = 0,
        total_count: int = 0,
        notifications_enabled: bool = True,
    ) -> None:
        if self.tray is None:
            return
        state = state or self.window._service
        if isinstance(state, str):
            state = ServiceState(
                connection="disconnected" if state == "disconnected" else "connected",
                state=state,
            )
        display = state.display_state
        if unread_count > 0:
            icon_state = "alert"
        elif display in {"running", "running_warning"}:
            icon_state = "ok"
        elif display in {"connecting", "loading"}:
            icon_state = "loading"
        else:
            icon_state = "error"
        try:
            self.tray.setIcon(load_tray_icon(icon_state))
            self.tray.setToolTip(
                _tray_tooltip(display, unread_count, total_count)
            )
        except Exception:
            pass
        self.set_notifications_enabled(notifications_enabled)
        if self.clear_action is not None:
            self.clear_action.setEnabled(total_count > 0)

    update_icon = update

    def hide(self) -> None:
        if self.tray is not None and hasattr(self.tray, "hide"):
            self.tray.hide()


def _tray_tooltip(display: str, unread_count: int, total_count: int) -> str:
    if unread_count > 0:
        noun = "alert" if unread_count == 1 else "alerts"
        return f"Kestrel — {unread_count} unread high/critical {noun}"
    if display == "running":
        noun = "alert" if total_count == 1 else "alerts"
        return f"Kestrel — Protected ({total_count} {noun})"
    if display == "running_warning":
        return "Kestrel — Protected (with warnings)"
    if display == "connecting":
        return "Kestrel — Connecting…"
    if display == "loading":
        return "Kestrel — Starting protection…"
    if display == "stopped":
        return "Kestrel — Monitoring stopped"
    if display == "disconnected":
        return "Kestrel — Not connected"
    return "Kestrel — Monitoring stopped"


class KestrelWindow(QWidget):
    """Compact floating alert card with a tray presence."""

    def __init__(
        self,
        client: PipeClient | None = None,
        *,
        auto_start: bool = True,
        feed: AlertFeedModel | None = None,
        preferences: Preferences | None = None,
        autostart: ScheduledTaskAutostart | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("Kestrel")
        self.resize(390, 480)
        self.setMinimumSize(340, 360)
        self.setWindowFlag(Qt.WindowType.Window, True)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose, False)
        self._application_icon = load_application_icon()
        if not self._application_icon.isNull():
            self.setWindowIcon(self._application_icon)

        self._service = ServiceState()
        self._client = client or PipeClient()
        self._feed = feed or AlertFeedModel(self)
        self._model = self._feed
        self._feed_model = self._feed
        self._preferences = preferences or Preferences()
        self._autostart = autostart or ScheduledTaskAutostart()
        self._cards: dict[str, AlertCard] = {}
        self._closing = False
        self._quitting = False
        self._first_position = True
        self._last_notification_alert: AlertItem | None = None
        self._burst_active = False
        self._burst_started = 0.0
        self._burst_buffer: list[AlertItem] = []
        try:
            self._initial_notifications = self._preferences.notifications_enabled()
        except Exception:
            self._initial_notifications = True

        self._build_ui()
        self._settings_dialog = SettingsDialog(
            self, autostart=self._autostart, parent=self
        )
        self._notify_checkbox = self._settings_dialog.notifications_checkbox
        self._notify_checkbox.blockSignals(True)
        self._notify_checkbox.setChecked(self._initial_notifications)
        self._notify_checkbox.blockSignals(False)
        self._tray_controller = TrayController(self, self)
        self._tray = self._tray_controller.tray
        self._tray_available = self._tray_controller.available

        self._burst_timer = QTimer(self)
        self._burst_timer.setSingleShot(True)
        self._burst_timer.setInterval(2000)
        self._burst_timer.timeout.connect(self._flush_burst)

        self._feed.alert_added.connect(self._on_alert_added)
        self._feed.alerts_changed.connect(self._reconcile_cards)
        self._feed.unread_changed.connect(self._unread_changed)
        self._status_card.retry_requested.connect(self._retry)
        self._notify_checkbox.toggled.connect(self._notifications_toggled)
        self._settings_button.clicked.connect(self.open_settings)
        self._clear_button.clicked.connect(self.clear_alerts)

        self._client.message.connect(self._ipc_message)
        self._client.connection_changed.connect(self._connection_changed)
        self._client.error.connect(self._client_error)

        self._update_status()
        if self._feed.count:
            self._reconcile_cards()
        self._update_controls()
        self._update_tray()

        if auto_start:
            QTimer.singleShot(0, self._start_client)

    # -- UI construction ---------------------------------------------------

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 10, 10, 8)
        layout.setSpacing(7)

        self._status_card = StatusCard(self)
        self._banner = self._status_card
        layout.addWidget(self._status_card)

        controls = QHBoxLayout()
        controls.setSpacing(8)
        self._alerts_label = QLabel("Alerts (0)", self)
        alerts_font = QFont(self.font())
        alerts_font.setBold(False)
        self._alerts_label.setFont(alerts_font)
        controls.addWidget(self._alerts_label, 1)

        self._settings_button = QPushButton("Settings", self)
        self._settings_button.setObjectName("settingsButton")
        self._settings_button.setAutoDefault(False)
        self._settings_button.setToolTip("Open Kestrel settings.")
        controls.addWidget(self._settings_button)

        self._clear_button = QPushButton("Clear", self)
        self._clear_button.setFlat(True)
        self._clear_button.setToolTip("Clear the visible alert feed.")
        self._clear_button.setEnabled(False)
        controls.addWidget(self._clear_button)
        layout.addLayout(controls)

        self._feed_stack = QStackedWidget(self)
        self._empty_state = QLabel(
            "All quiet — alerts will appear here.", self
        )
        self._empty_state.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._empty_state.setWordWrap(True)
        self._empty_state.setStyleSheet("QLabel { color: #777; padding: 24px; }")
        self._feed_stack.addWidget(self._empty_state)

        self._scroll_area = QScrollArea(self)
        self._scroll_area.setWidgetResizable(True)
        self._scroll_area.setFrameShape(QFrame.Shape.NoFrame)
        self._feed_widget = QWidget(self._scroll_area)
        self._feed_layout = QVBoxLayout(self._feed_widget)
        self._feed_layout.setContentsMargins(0, 0, 0, 0)
        self._feed_layout.setSpacing(6)
        self._feed_layout.addStretch(1)
        self._scroll_area.setWidget(self._feed_widget)
        self._feed_stack.addWidget(self._scroll_area)
        layout.addWidget(self._feed_stack, 1)

        self._feed_stack.setCurrentWidget(self._empty_state)

    # -- state helpers -----------------------------------------------------

    @property
    def _state(self) -> str:
        """Current wire state, kept as a string for compatibility."""

        return self._service.state

    @property
    def service_state(self) -> ServiceState:
        return self._service

    @property
    def _service_state(self) -> ServiceState:
        return self._service

    @property
    def alert_feed(self) -> AlertFeedModel:
        return self._feed

    @property
    def feed(self) -> AlertFeedModel:
        return self._feed

    @property
    def alerts(self) -> list[AlertItem]:
        return self._feed.alerts

    @property
    def notifications_enabled(self) -> bool:
        return self._notify_checkbox.isChecked()

    def _notifications_enabled(self) -> bool:
        return self.notifications_enabled

    def _is_service_connected(self) -> bool:
        return bool(getattr(self._client, "connected", False))

    def _persist_notifications(self, enabled: bool) -> None:
        self._preferences.set_notifications_enabled(bool(enabled))

    @property
    def settings_dialog(self) -> SettingsDialog:
        return self._settings_dialog

    def open_settings(self) -> SettingsDialog | None:
        if self._closing:
            return None
        self._settings_dialog.open_dialog()
        return self._settings_dialog

    def request_settings_get(self, request_id: str | None = None) -> bool:
        method = getattr(self._client, "request_settings", None)
        if method is None:
            method = getattr(self._client, "send_settings_get", None)
        if method is None:
            return False
        try:
            result = method(request_id)
        except Exception as exc:
            self._client_error(str(exc))
            return False
        return bool(result)

    def request_settings_save(
        self,
        request_id: str | None = None,
        *,
        base_url: str,
        model: str,
        api_key: str = "",
        clear_api_key: bool = False,
    ) -> bool:
        method = getattr(self._client, "save_settings", None)
        if method is None:
            method = getattr(self._client, "send_settings_set", None)
        if method is None:
            return False
        try:
            result = method(
                base_url=base_url,
                model=model,
                api_key=api_key,
                clear_api_key=clear_api_key,
                request_id=request_id,
            )
        except Exception as exc:
            self._client_error(str(exc))
            return False
        return bool(result)

    def _update_status(self) -> None:
        self._status_card.update_state(self._service)
        self._update_tray()

    def _update_tray(self) -> None:
        if not hasattr(self, "_tray_controller"):
            return
        # Keep the controller in sync when tests (or a custom host) replace
        # the public tray object.
        if (
            self._tray is not None
            and self._tray is not self._tray_controller.tray
        ):
            self._tray_controller.tray = self._tray
        self._tray_controller.update(
            self._service,
            self._feed.unread_count,
            self._feed.count,
            self.notifications_enabled,
        )

    def _update_controls(self) -> None:
        count = self._feed.count
        text = f"Alerts ({count})"
        if self._alerts_label.text() != text:
            self._alerts_label.setText(text)
        font = QFont(self._alerts_label.font())
        font.setBold(count > 0)
        self._alerts_label.setFont(font)
        self._clear_button.setEnabled(count > 0)
        self._feed_stack.setCurrentWidget(
            self._scroll_area if count else self._empty_state
        )
        if self._tray_controller.clear_action is not None:
            self._tray_controller.clear_action.setEnabled(count > 0)

    def _unread_changed(self, _count: int) -> None:
        self._update_controls()
        self._update_tray()

    # -- feed rendering ----------------------------------------------------

    def _make_card(self, alert: AlertItem) -> AlertCard:
        card = AlertCard(alert, self._feed_widget)
        card.dismissed.connect(self.dismiss_alert)
        self._cards[alert.id] = card
        return card

    def _on_alert_added(self, alert: AlertItem) -> None:
        if alert.id not in self._cards:
            self._make_card(alert)
        self._reconcile_cards()
        if self.notifications_enabled:
            self._notify_alert(alert)

    def _reconcile_cards(self) -> None:
        live_ids = {alert.id for alert in self._feed.alerts}
        for alert_id in list(self._cards):
            if alert_id not in live_ids:
                card = self._cards.pop(alert_id)
                self._feed_layout.removeWidget(card)
                card.deleteLater()
        # Ensure every alert has a card and that order matches the model
        # (newest first).  This also handles a pre-populated feed.
        for index, alert in enumerate(self._feed.alerts):
            card = self._cards.get(alert.id)
            if card is None:
                card = self._make_card(alert)
            current_index = self._feed_layout.indexOf(card)
            if current_index != index:
                self._feed_layout.removeWidget(card)
                self._feed_layout.insertWidget(index, card)
        self._update_controls()

    def _rebuild_feed(self) -> None:
        for card in self._cards.values():
            self._feed_layout.removeWidget(card)
            card.deleteLater()
        self._cards.clear()
        for index, alert in enumerate(self._feed.alerts):
            self._make_card(alert)
            self._feed_layout.insertWidget(index, self._cards[alert.id])
        self._update_controls()

    def dismiss_alert(self, alert: AlertItem | str) -> None:
        self._feed.dismiss(alert)

    def clear_alerts(self) -> None:
        self._burst_timer.stop()
        self._burst_buffer.clear()
        self._burst_active = False
        self._feed.clear()
        self._update_controls()
        self._update_tray()

    clear_feed = clear_alerts

    # -- window/tray behaviour --------------------------------------------

    def _position_near_tray(self) -> None:
        screen = QGuiApplication.primaryScreen()
        if screen is None:
            return
        geometry = screen.availableGeometry()
        width = max(self.width(), self.minimumWidth())
        height = max(self.height(), self.minimumHeight())
        x = geometry.right() - width - 12
        y = geometry.bottom() - height - 12
        self.move(
            max(geometry.left() + 12, x),
            max(geometry.top() + 12, y),
        )
        self._first_position = False

    def show_window(self) -> None:
        if self._closing:
            return
        self._position_near_tray()
        self.showNormal()
        self.raise_()
        self.activateWindow()
        self._mark_all_read()

    _show_window = show_window

    def _mark_all_read(self) -> None:
        self._feed.mark_all_read()
        self._update_tray()

    def showEvent(self, event) -> None:
        if self._first_position:
            self._position_near_tray()
        super().showEvent(event)
        self._mark_all_read()

    def focusInEvent(self, event) -> None:
        super().focusInEvent(event)
        self._mark_all_read()

    def closeEvent(self, event) -> None:
        if self._quitting:
            event.accept()
            return
        event.ignore()
        self.hide()

    def quit(self) -> None:
        if self._quitting:
            return
        self._quitting = True
        self._closing = True
        self._burst_timer.stop()
        try:
            self._client.stop()
        finally:
            self._tray_controller.hide()
            self.hide()
            QApplication.quit()

    # -- IPC state machine -------------------------------------------------

    def _start_client(self) -> None:
        if self._closing:
            return
        self._service.connecting()
        self._update_status()
        self._client.start()

    def _retry(self) -> None:
        if self._closing:
            return
        connected = bool(getattr(self._client, "connected", False))
        if connected and self._client.retry():
            self._service.connecting()
            self._update_status()
            return
        self._service.connecting()
        self._update_status()
        self._client.start()

    @pyqtSlot(object)
    def _ipc_message(self, payload: object) -> None:
        if self._closing or not isinstance(payload, dict):
            return
        kind = str(payload.get("type") or "")
        if kind == "hello":
            self._handle_hello(payload)
        elif kind == "progress":
            self._handle_progress(payload)
        elif kind == "status":
            self._handle_status(payload)
        elif kind == "event":
            self._handle_event(payload)
        elif kind == "settings":
            self._settings_dialog.handle_settings_response(payload)

    def _handle_hello(self, payload: dict[str, Any]) -> None:
        self._service.apply_hello(payload)
        self._update_status()

    def _handle_progress(self, payload: dict[str, Any]) -> None:
        self._service.apply_progress(payload)
        self._update_status()

    def _handle_status(self, payload: dict[str, Any]) -> None:
        self._service.apply_status(payload)
        self._update_status()

    def _handle_event(self, payload: dict[str, Any]) -> None:
        self._feed.add_event_message(payload)

    @pyqtSlot(bool)
    def _connection_changed(self, connected: bool) -> None:
        if self._closing:
            return
        if connected:
            self._service.connected()
        else:
            self._service.disconnected()
        self._update_status()
        if hasattr(self, "_settings_dialog"):
            self._settings_dialog.on_connection_changed(connected)

    @pyqtSlot(str)
    def _client_error(self, text: str) -> None:
        if self._closing:
            return
        reason = _connection_reason(text)
        self._service.disconnected(reason, text)
        self._update_status()

    # -- notifications -----------------------------------------------------

    def _notifications_toggled(self, enabled: bool) -> None:
        if hasattr(self, "_tray_controller"):
            self._tray_controller.set_notifications_enabled(enabled)
        if not enabled:
            self._burst_timer.stop()
            self._burst_buffer.clear()
            self._burst_active = False

    def _set_notifications_enabled(self, enabled: bool) -> None:
        enabled = bool(enabled)
        if self._notify_checkbox.isChecked() != enabled:
            self._notify_checkbox.blockSignals(True)
            self._notify_checkbox.setChecked(enabled)
            self._notify_checkbox.blockSignals(False)
        self._notifications_toggled(enabled)

    def _notify_alert(self, alert: AlertItem) -> None:
        if not self.notifications_enabled:
            return
        now = time.monotonic()
        if not self._burst_active or now - self._burst_started >= 2.0:
            self._burst_active = True
            self._burst_started = now
            self._burst_buffer.clear()
            self._last_notification_alert = alert
            self._show_alert_notification(alert)
            self._burst_timer.start(2000)
        else:
            self._burst_buffer.append(alert)

    def _show_alert_notification(self, alert: AlertItem) -> None:
        critical = alert.is_critical
        title = (
            "Critical alert — Kestrel" if critical else "High alert — Kestrel"
        )
        rule_title = alert.title
        body = (
            f"{rule_title}\n"
            f"{event_type_name(alert.event.event_id)}: {alert.summary}"
        )
        if len(body) > 220:
            body = body[:217].rstrip() + "..."
        self._show_notification(title, body, critical)

    def _flush_burst(self) -> None:
        buffered = list(self._burst_buffer)
        self._burst_buffer.clear()
        self._burst_active = False
        if not buffered or not self.notifications_enabled:
            return
        count = len(buffered)
        noun = "alert" if count == 1 else "alerts"
        critical = any(alert.is_critical for alert in buffered)
        self._last_notification_alert = buffered[-1]
        self._show_notification(
            "Kestrel alerts",
            f"{count} more high/critical {noun} detected",
            critical,
        )

    def _show_notification(
        self, title: str, message: str, critical: bool
    ) -> None:
        if not self.notifications_enabled:
            return
        if self._tray is None:
            return
        icon = (
            QSystemTrayIcon.MessageIcon.Critical
            if critical
            else QSystemTrayIcon.MessageIcon.Warning
        )
        try:
            self._tray.showMessage(title, message, icon, 10_000)
        except Exception:
            pass

    def _notification_clicked(self) -> None:
        self.show_window()
        alert = self._last_notification_alert
        if alert is None:
            return
        card = self._cards.get(alert.id)
        if card is None:
            return
        self._scroll_area.ensureWidgetVisible(card, 0, 0)
        card.set_expanded(True)
        card.setFocus()


def _connection_reason(text: str) -> str:
    lowered = str(text).casefold()
    if "access" in lowered and "denied" in lowered:
        return "Kestrel must run as administrator to reach the service."
    if "server" in lowered and ("account" in lowered or "trust" in lowered):
        return "The sigmatch service could not be verified."
    if (
        "cannot connect" in lowered
        or "cannot find" in lowered
        or "error 2" in lowered
        or "pipe" in lowered and "busy" in lowered
    ):
        return "Service isn't running or the pipe isn't available."
    if "closed" in lowered or "lost" in lowered:
        return "The connection to the service was lost."
    return "The connection to the sigmatch service failed."


__all__ = [
    "ACCENT_AMBER",
    "ACCENT_GREEN",
    "ACCENT_RED",
    "AlertCard",
    "KestrelWindow",
    "ProblemDetailsDialog",
    "SEVERITY_COLORS",
    "StatusCard",
    "TrayController",
    "choose_style_name",
    "load_application_icon",
    "load_tray_icon",
]
