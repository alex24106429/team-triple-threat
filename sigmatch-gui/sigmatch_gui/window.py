"""PyQt6 main window for the standalone sigmatch desktop GUI."""

from __future__ import annotations

import html
import sys
from pathlib import Path
from typing import Callable

from PyQt6.QtCore import QModelIndex, Qt, QTimer, pyqtSlot
from PyQt6.QtGui import QFont, QFontDatabase, QIcon, QPalette
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMainWindow,
    QMenu,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QSizePolicy,
    QSplitter,
    QStackedWidget,
    QStyle,
    QStyleFactory,
    QSystemTrayIcon,
    QTabWidget,
    QTableView,
    QTableWidget,
    QTableWidgetItem,
    QTextBrowser,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from .client import PipeClient
from .models import (
    BATCH_INTERVAL_MS,
    LEVEL_HTML_COLOR,
    MAX_PENDING_EVENTS,
    EventFilterProxyModel,
    EventTableModel,
    IpcEvent,
    IpcRule,
    LiveEventRow,
    Problem,
    _format_count,
    _local_timestamp,
    _overflow_indices,
    rules_by_severity,
)
from .render import event_summary, event_type_name, render_event_xml


def _windows_build_number() -> int | None:
    """Return the Windows build number, or None when not running on Windows."""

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


def load_application_icon() -> QIcon:
    """Load the custom sigmatch icon from source or installed package data."""

    package_dir = Path(__file__).resolve().parent
    icon = QIcon()
    candidates = (
        package_dir / "assets" / "icon.ico",
        package_dir / "assets" / "icon.png",
    )
    for path in candidates:
        if path.is_file():
            icon.addFile(str(path))
    return icon


def _connection_problem(text: str) -> Problem:
    lowered = text.lower()
    if "cannot connect" in lowered or "cannot find" in lowered or "error 2" in lowered:
        return Problem(
            "Cannot connect to the sigmatch service.",
            "The sigmatch service is not running, the named pipe is not "
            "available, or this GUI is not authorised to connect. Start the "
            "service, then click Retry.",
            "Technical details:\n"
            + text
            + "\n\n"
            + "Start the service with:\n"
            + "  python -m sigmatch service start\n"
            + "For development, run:\n"
            + "  python -m sigmatch run",
        )
    if "server" in lowered and ("account" in lowered or "trust" in lowered):
        return Problem(
            "The named-pipe server could not be verified.",
            "Another process is listening on the sigmatch pipe, or the service "
            "is running under an unexpected account. Stop the other process "
            "and restart the sigmatch service.",
            f"Technical details:\n{text}",
        )
    if "access" in lowered and "denied" in lowered:
        return Problem(
            "Access to the sigmatch service was denied.",
            "The GUI must run elevated, and the service pipe only accepts "
            "SYSTEM/Administrators. Restart the GUI with administrator rights.",
            f"Technical details:\n{text}",
        )
    return Problem(
        "The connection to the sigmatch service failed.",
        "sigmatch could not maintain the named-pipe connection. Check that "
        "the service is running, then click Retry.",
        f"Technical details:\n{text}",
    )


class ProblemDetailsDialog(QDialog):
    def __init__(self, problem: Problem, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Problem details")
        self.resize(780, 500)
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

        details = QPlainTextEdit(problem.details or "(no additional details)")
        details.setReadOnly(True)
        details.setFont(
            QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
        )
        details.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        layout.addWidget(details, 1)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.accept)
        buttons.accepted.connect(self.accept)
        layout.addWidget(buttons)


class Banner(QFrame):
    """Inline progress / warning / error banner above the event table."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("statusBanner")
        self.setFrameShape(QFrame.Shape.StyledPanel)
        self.setFrameShadow(QFrame.Shadow.Raised)
        self.setBackgroundRole(QPalette.ColorRole.AlternateBase)
        self.setAutoFillBackground(True)
        self.setVisible(False)
        self.kind = ""
        self._details_text = ""
        self._retry: Callable[[], None] | None = None

        outer = QHBoxLayout(self)
        outer.setContentsMargins(12, 9, 10, 9)
        outer.setSpacing(10)

        self._icon = QLabel()
        self._icon.setFixedSize(24, 24)
        self._icon.setAlignment(Qt.AlignmentFlag.AlignTop)
        outer.addWidget(self._icon)

        content = QVBoxLayout()
        content.setSpacing(4)
        self._title = QLabel()
        title_font = QFont(self.font())
        title_font.setBold(True)
        self._title.setFont(title_font)
        self._title.setWordWrap(True)
        content.addWidget(self._title)

        self._detail = QLabel()
        self._detail.setWordWrap(True)
        self._detail.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        self._detail.setSizePolicy(
            QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred
        )
        content.addWidget(self._detail)

        self._progress = QProgressBar()
        self._progress.setFixedHeight(18)
        self._progress.setTextVisible(True)
        self._progress.setMinimumWidth(280)
        content.addWidget(self._progress)
        outer.addLayout(content, 1)

        actions = QVBoxLayout()
        actions.setSpacing(5)
        self._retry_button = QPushButton("Retry")
        self._retry_button.clicked.connect(self._retry_clicked)
        actions.addWidget(self._retry_button)

        self._details_button = QPushButton("Details...")
        self._details_button.clicked.connect(self._show_details)
        actions.addWidget(self._details_button)

        self._dismiss_button = QToolButton()
        self._dismiss_button.setAutoRaise(True)
        self._dismiss_button.setToolTip("Dismiss")
        self._dismiss_button.setIcon(
            self.style().standardIcon(
                QStyle.StandardPixmap.SP_TitleBarCloseButton
            )
        )
        self._dismiss_button.clicked.connect(self.hide_banner)
        actions.addWidget(self._dismiss_button)
        outer.addLayout(actions)

        self._hide_timer = QTimer(self)
        self._hide_timer.setSingleShot(True)
        self._hide_timer.timeout.connect(self.hide_banner)

    def _set_icon(self, standard_pixmap: QStyle.StandardPixmap) -> None:
        self._icon.setPixmap(
            self.style().standardIcon(standard_pixmap).pixmap(24, 24)
        )

    def _reset_buttons(self) -> None:
        self._retry_button.hide()
        self._details_button.hide()
        self._dismiss_button.hide()
        self._retry = None
        self._details_text = ""

    def show_loading(
        self,
        title: str,
        detail: str,
        current: int | None = None,
        total: int | None = None,
        *,
        tooltip: str = "",
    ) -> None:
        self._hide_timer.stop()
        self.kind = "loading"
        self._reset_buttons()
        self._set_icon(QStyle.StandardPixmap.SP_MessageBoxInformation)
        self._title.setText(title)
        self._detail.setText(detail)
        self._detail.setToolTip(tooltip)
        if current is None or total is None or total <= 0:
            self._progress.setRange(0, 0)
            self._progress.setTextVisible(False)
        else:
            self._progress.setRange(0, max(1, total))
            self._progress.setValue(max(0, min(current, total)))
            self._progress.setFormat("%v / %m files (%p%)")
            self._progress.setTextVisible(True)
        self._progress.show()
        self.show()

    def show_warning(
        self,
        problem: Problem,
        *,
        timeout_ms: int = 10_000,
        retry: Callable[[], None] | None = None,
    ) -> None:
        self._hide_timer.stop()
        self.kind = "warning"
        self._reset_buttons()
        self._set_icon(QStyle.StandardPixmap.SP_MessageBoxWarning)
        self._title.setText(problem.title)
        self._detail.setText(problem.message)
        self._detail.setToolTip(problem.details)
        self._details_text = problem.details
        self._retry = retry
        self._progress.hide()
        self._retry_button.setVisible(retry is not None)
        self._details_button.setVisible(bool(problem.details))
        self._dismiss_button.show()
        self.show()
        if timeout_ms > 0:
            self._hide_timer.start(timeout_ms)

    def show_error(
        self,
        problem: Problem,
        *,
        retry: Callable[[], None] | None = None,
    ) -> None:
        self._hide_timer.stop()
        self.kind = "error"
        self._reset_buttons()
        self._set_icon(QStyle.StandardPixmap.SP_MessageBoxCritical)
        self._title.setText(problem.title)
        self._detail.setText(problem.message)
        self._detail.setToolTip(problem.details)
        self._details_text = problem.details
        self._retry = retry
        self._progress.hide()
        self._retry_button.setVisible(retry is not None)
        self._details_button.setVisible(bool(problem.details))
        self._dismiss_button.show()
        self.show()

    def hide_banner(self) -> None:
        self._hide_timer.stop()
        self.kind = ""
        self.hide()

    def _retry_clicked(self) -> None:
        callback = self._retry
        self.hide_banner()
        if callback is not None:
            callback()

    def _show_details(self) -> None:
        dialog = ProblemDetailsDialog(
            Problem(
                self._title.text(),
                self._detail.text(),
                self._details_text,
            ),
            self.window(),
        )
        dialog.exec()


class MainWindow(QMainWindow):
    def __init__(
        self,
        client: PipeClient | None = None,
        *,
        auto_start: bool = True,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("sigmatch - Live Sysmon")
        self.resize(1320, 860)
        self.setMinimumSize(900, 560)
        self._application_icon = load_application_icon()
        if not self._application_icon.isNull():
            self.setWindowIcon(self._application_icon)

        self._client = client or PipeClient()
        self._closing = False
        self._state = "starting"
        self._rules_count = 0
        self._files_scanned = 0
        self._total_events = 0
        self._total_matches = 0
        self._pending: list[LiveEventRow] = []
        self._first_event_seen = False
        self._tray: QSystemTrayIcon | None = None
        self._tray_available = False
        self._last_notification_row: LiveEventRow | None = None

        self._build_ui()
        self._setup_notifications()
        self._matched_only_checkbox.toggled.connect(
            self._matched_only_changed
        )
        self._notify_checkbox.toggled.connect(self._notify_toggled)
        self._banner.show_loading(
            "Starting sigmatch...",
            "Connecting to the sigmatch service.",
            None,
            None,
        )
        self._update_totals()

        self._flush_timer = QTimer(self)
        self._flush_timer.setInterval(BATCH_INTERVAL_MS)
        self._flush_timer.timeout.connect(self._flush_events)
        self._flush_timer.start()

        self._client.message.connect(self._ipc_message)
        self._client.connection_changed.connect(self._connection_changed)
        self._client.error.connect(self._client_error)

        if auto_start:
            QTimer.singleShot(0, self._start_client)

    # -- UI construction ---------------------------------------------------

    def _build_ui(self) -> None:
        central = QWidget(self)
        layout = QVBoxLayout(central)
        layout.setContentsMargins(10, 8, 10, 0)
        layout.setSpacing(8)
        self.setCentralWidget(central)

        self._banner = Banner(central)
        layout.addWidget(self._banner)

        filter_bar = QHBoxLayout()
        filter_bar.setContentsMargins(2, 0, 2, 0)
        filter_bar.setSpacing(20)
        self._matched_only_checkbox = QCheckBox(
            "Only events with Sigma matches"
        )
        self._matched_only_checkbox.setChecked(False)
        self._matched_only_checkbox.setToolTip(
            "Hide live events that did not match any Sigma rule."
        )
        self._notify_checkbox = QCheckBox(
            "Notify for high/critical matches"
        )
        self._notify_checkbox.setChecked(True)
        self._notify_checkbox.setToolTip(
            "Show a Windows notification when an event matches a high or "
            "critical Sigma rule."
        )
        filter_bar.addWidget(self._matched_only_checkbox)
        filter_bar.addWidget(self._notify_checkbox)
        filter_bar.addStretch(1)
        layout.addLayout(filter_bar)

        splitter = QSplitter(Qt.Orientation.Vertical, central)
        splitter.setChildrenCollapsible(False)

        self._model = EventTableModel(self)
        self._proxy = EventFilterProxyModel(self)
        self._proxy.setSourceModel(self._model)
        self._table = QTableView(splitter)
        self._table.setModel(self._proxy)
        self._table.setAlternatingRowColors(True)
        self._table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        self._table.setSelectionMode(
            QAbstractItemView.SelectionMode.SingleSelection
        )
        self._table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )
        self._table.setWordWrap(False)
        self._table.setTextElideMode(Qt.TextElideMode.ElideRight)
        self._table.setShowGrid(False)
        self._table.verticalHeader().setVisible(False)
        self._table.verticalHeader().setDefaultSectionSize(24)
        self._table.setAccessibleName("Live Sysmon events")

        header = self._table.horizontalHeader()
        header.setStretchLastSection(False)
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.Fixed)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.Fixed)
        header.setSectionResizeMode(5, QHeaderView.ResizeMode.Fixed)
        self._table.setColumnWidth(0, 142)
        self._table.setColumnWidth(1, 190)
        self._table.setColumnWidth(3, 72)
        self._table.setColumnWidth(4, 92)
        self._table.setColumnWidth(5, 78)
        self._table.selectionModel().currentRowChanged.connect(
            self._current_row_changed
        )
        splitter.addWidget(self._table)

        self._details_stack = QStackedWidget(splitter)

        placeholder = QLabel(
            "Click an event to inspect its fields and any matched Sigma rules."
        )
        placeholder.setAlignment(Qt.AlignmentFlag.AlignCenter)
        placeholder.setWordWrap(True)
        placeholder_palette = placeholder.palette()
        placeholder_palette.setColor(
            QPalette.ColorRole.WindowText,
            self.palette().color(QPalette.ColorRole.PlaceholderText),
        )
        placeholder.setPalette(placeholder_palette)
        self._details_stack.addWidget(placeholder)

        details = QWidget(self._details_stack)
        details_layout = QVBoxLayout(details)
        details_layout.setContentsMargins(2, 4, 2, 4)
        details_layout.setSpacing(3)

        self._detail_header = QLabel("Select an event")
        header_font = QFont(self.font())
        header_font.setBold(True)
        self._detail_header.setFont(header_font)
        self._detail_header.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        details_layout.addWidget(self._detail_header)

        self._detail_meta = QLabel()
        self._detail_meta.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        details_layout.addWidget(self._detail_meta)

        self._tabs = QTabWidget(details)
        self._rules_view = QTextBrowser()
        self._rules_view.setOpenExternalLinks(False)
        self._rules_view.setOpenLinks(False)
        self._fields_view = QTableWidget(0, 2)
        self._fields_view.setHorizontalHeaderLabels(["Field", "Value"])
        self._fields_view.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )
        self._fields_view.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        self._fields_view.setSelectionMode(
            QAbstractItemView.SelectionMode.SingleSelection
        )
        self._fields_view.setAlternatingRowColors(True)
        self._fields_view.setShowGrid(False)
        self._fields_view.setWordWrap(False)
        self._fields_view.verticalHeader().setVisible(False)
        self._fields_view.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.ResizeMode.ResizeToContents
        )
        self._fields_view.horizontalHeader().setSectionResizeMode(
            1, QHeaderView.ResizeMode.Stretch
        )
        self._raw_view = QPlainTextEdit()
        self._raw_view.setReadOnly(True)
        self._raw_view.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self._raw_view.setFont(
            QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
        )
        self._tabs.addTab(self._rules_view, "Matched rules")
        self._tabs.addTab(self._fields_view, "Event fields")
        self._tabs.addTab(self._raw_view, "Raw XML")
        details_layout.addWidget(self._tabs, 1)

        self._details_stack.addWidget(details)
        self._details_stack.setCurrentIndex(0)
        splitter.addWidget(self._details_stack)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        splitter.setSizes([590, 280])
        layout.addWidget(splitter, 1)

        self._status_label = QLabel("Starting...")
        self._status_label.setSizePolicy(
            QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred
        )
        self._status_label.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        self._totals_label = QLabel()
        self._totals_label.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        self.statusBar().addWidget(self._status_label, 1)
        self.statusBar().addPermanentWidget(self._totals_label)

    # -- display filter and notifications ---------------------------------

    def _matched_only_changed(self, enabled: bool) -> None:
        self._proxy.set_matched_only(enabled)
        self._table.clearSelection()
        self._table.setCurrentIndex(QModelIndex())
        self._clear_details()
        self._table.scrollToBottom()

    def _setup_notifications(self) -> None:
        try:
            self._tray_available = QSystemTrayIcon.isSystemTrayAvailable()
            icon = self.windowIcon()
            if icon.isNull():
                icon = load_application_icon()
            if icon.isNull():
                icon = self.style().standardIcon(
                    QStyle.StandardPixmap.SP_ComputerIcon
                )
                self.setWindowIcon(icon)
            tray = QSystemTrayIcon(icon, self)
            tray.setToolTip("sigmatch - Live Sysmon")
            menu = QMenu(self)
            menu.addAction("Open sigmatch", self._show_window)
            menu.addAction("Quit sigmatch", self.close)
            tray.setContextMenu(menu)
            tray.messageClicked.connect(self._notification_clicked)
            self._tray = tray
        except Exception:
            self._tray = None
            self._tray_available = False
        if not self._tray_available:
            self._notify_checkbox.setToolTip(
                "Windows notifications are not available in this session. "
                "Live monitoring still works."
            )
        self._update_tray_visibility()

    def _update_tray_visibility(self) -> None:
        if self._tray is None:
            return
        if self._notify_checkbox.isChecked() and self._tray_available:
            self._tray.show()
        else:
            self._tray.hide()

    def _notify_toggled(self, _enabled: bool) -> None:
        self._update_tray_visibility()

    def _show_window(self) -> None:
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def _notification_clicked(self) -> None:
        self._show_window()
        row = self._last_notification_row
        if row is None:
            return
        if self._pending:
            self._flush_events()
        for source_row in range(self._model.rowCount() - 1, -1, -1):
            if self._model.row_at(source_row) is row:
                index = self._proxy.mapFromSource(
                    self._model.index(source_row, 0)
                )
                if index.isValid():
                    self._table.selectRow(index.row())
                    self._table.scrollTo(
                        index,
                        QAbstractItemView.ScrollHint.PositionAtCenter,
                    )
                return

    def _notify_high_critical(self, row: LiveEventRow) -> None:
        relevant = [
            rule
            for rule in row.rules
            if rule.level.lower() in {"high", "critical"}
        ]
        if not relevant:
            return
        relevant = rules_by_severity(relevant)
        critical = relevant[0].level.lower() == "critical"
        title = (
            "Critical Sigma match"
            if critical
            else "High severity Sigma match"
        )
        rule_titles = [rule.title for rule in relevant[:2]]
        if len(relevant) > 2:
            rule_titles.append(f"+{len(relevant) - 2} more")
        summary = " ".join(row.summary.splitlines())
        message = (
            " | ".join(rule_titles)
            + chr(10)
            + f"Event {row.event.event_id} - "
            + f"{event_type_name(row.event.event_id)}: {summary}"
        )
        if len(message) > 350:
            message = message[:347] + "..."
        self._last_notification_row = row
        self._show_notification(title, message, critical)

    def _show_notification(
        self, title: str, message: str, critical: bool
    ) -> None:
        if not self._notify_checkbox.isChecked():
            return
        if not self._tray_available or self._tray is None:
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

    # -- IPC -----------------------------------------------------------------

    def _start_client(self) -> None:
        if self._closing:
            return
        self._banner.show_loading(
            "Connecting to sigmatch...",
            "Waiting for the sigmatch service named pipe.",
            None,
            None,
        )
        self._status_label.setText("Connecting to the sigmatch service...")
        self._status_label.setToolTip("")
        self._update_totals()
        self._client.start()

    def _retry(self) -> None:
        if self._closing:
            return
        connected = getattr(self._client, "connected", True)
        if connected:
            self._banner.show_loading(
                "Retrying...",
                "Asking the sigmatch service to reload rules and restart ETW.",
                None,
                None,
            )
            self._status_label.setText("Retrying the sigmatch service...")
            if self._client.retry():
                return
        self._banner.show_loading(
            "Reconnecting...",
            "Waiting for the sigmatch service named pipe.",
            None,
            None,
        )
        self._status_label.setText("Reconnecting to the sigmatch service...")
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

    def _handle_hello(self, payload: dict) -> None:
        state = str(payload.get("state") or "running").lower()
        self._state = state
        self._rules_count = int(payload.get("rules_count") or 0)
        self._files_scanned = int(payload.get("files_scanned") or 0)
        if "total_events" in payload and payload["total_events"] is not None:
            self._total_events = int(payload["total_events"])
        if "total_matches" in payload and payload["total_matches"] is not None:
            self._total_matches = int(payload["total_matches"])

        warning = payload.get("warning")
        error = payload.get("error")
        if state == "loading":
            self._banner.show_loading(
                "Loading Sigma rules...",
                "The sigmatch service is discovering and compiling rules.",
                None,
                None,
            )
            self._status_label.setText("The sigmatch service is loading Sigma rules...")
        elif state == "running":
            self._banner.hide_banner()
            if warning:
                self._banner.show_warning(
                    Problem.from_payload(warning), timeout_ms=12_000
                )
                self._status_label.setToolTip(
                    Problem.from_payload(warning).details
                )
            else:
                self._status_label.setToolTip("")
            self._status_label.setText(
                f"Live - following Microsoft-Windows-Sysmon/Operational "
                f"({_format_count(self._rules_count)} rules)."
            )
        elif state == "error":
            problem = (
                Problem.from_payload(error)
                if isinstance(error, dict)
                else Problem(
                    "The sigmatch service reported an error.",
                    "The service could not load rules or start ETW.",
                    "Click Retry to ask the service to try again.",
                )
            )
            self._banner.show_error(problem, retry=self._retry)
            self._status_label.setText(
                "sigmatch service error. See the message above."
            )
            self._status_label.setToolTip(problem.details)
        elif state == "stopped":
            self._banner.show_warning(
                Problem(
                    "The sigmatch service stopped monitoring.",
                    "The service is still running. Click Retry to restart ETW.",
                ),
                timeout_ms=0,
                retry=self._retry,
            )
            self._status_label.setText("Live monitoring stopped.")
        self._update_totals()

    def _handle_progress(self, payload: dict) -> None:
        stage = str(payload.get("stage") or "loading")
        current = int(payload.get("current") or 0)
        total = int(payload.get("total") or 0)
        path = str(payload.get("path") or "")
        name = Path(path).name if path else ""
        if stage == "discovering":
            detail = f"{_format_count(current)} rule file(s) found"
            if name:
                detail += f" - {name}"
            self._banner.show_loading(
                "Scanning for Sigma rules...",
                detail,
                None,
                None,
                tooltip=path,
            )
            self._status_label.setText("Scanning for Sigma rule files...")
        else:
            detail = (
                f"{_format_count(current)} of {_format_count(total)} files"
            )
            if name:
                detail += f" - {name}"
            self._banner.show_loading(
                "Loading Sigma rules...",
                detail,
                current,
                total,
                tooltip=path,
            )
            self._status_label.setText(
                f"Loading Sigma rules: {_format_count(current)} / "
                f"{_format_count(total)} files"
            )
        self._status_label.setToolTip(path)

    def _handle_status(self, payload: dict) -> None:
        state = str(payload.get("state") or "").lower()
        if state:
            self._state = state
        if "rules_count" in payload:
            self._rules_count = int(payload.get("rules_count") or 0)
        if "total_events" in payload:
            self._total_events = int(payload.get("total_events") or 0)
        if "total_matches" in payload:
            self._total_matches = int(payload.get("total_matches") or 0)
        if state == "error":
            error = payload.get("error")
            problem = (
                Problem.from_payload(error)
                if isinstance(error, dict)
                else Problem(
                    "The sigmatch service reported an error.",
                    "The service could not continue monitoring.",
                )
            )
            self._banner.show_error(problem, retry=self._retry)
            self._status_label.setText("sigmatch service error.")
        elif state == "stopped":
            self._banner.show_warning(
                Problem(
                    "The sigmatch service stopped monitoring.",
                    "The service is still running. Click Retry to restart ETW.",
                ),
                timeout_ms=0,
                retry=self._retry,
            )
            self._status_label.setText("Live monitoring stopped.")
        self._update_totals()

    def _handle_event(self, payload: dict) -> None:
        event_payload = payload.get("event")
        if not isinstance(event_payload, dict):
            return
        event = IpcEvent.from_payload(event_payload)
        rules = tuple(
            IpcRule.from_payload(item)
            for item in (payload.get("rules") or ())
            if isinstance(item, dict)
        )
        row = LiveEventRow(
            event=event,
            rules=rules,
            summary=event_summary(event),
        )
        self._queue_event(row)

    @pyqtSlot(bool)
    def _connection_changed(self, connected: bool) -> None:
        if self._closing:
            return
        if connected:
            # A hello may arrive before the connection signal; never overwrite
            # a live/error state with the transient "connected" banner.
            if self._state in {"running", "error", "stopped"}:
                return
            if self._banner.kind in {"error", "loading"}:
                self._banner.show_loading(
                    "Connected to sigmatch...",
                    "Waiting for the service hello message.",
                    None,
                    None,
                )
            self._status_label.setText("Connected to the sigmatch service.")
        else:
            problem = Problem(
                "Connection to the sigmatch service lost.",
                "The GUI will keep trying to reconnect. Start or restart the "
                "sigmatch service, then click Retry.",
                "The named pipe closed. If the service is running, check that "
                "the GUI is authorised to connect.",
            )
            self._banner.show_error(problem, retry=self._retry)
            self._status_label.setText(
                "Disconnected from the sigmatch service."
            )

    @pyqtSlot(str)
    def _client_error(self, text: str) -> None:
        if self._closing:
            return
        problem = _connection_problem(text)
        self._banner.show_error(problem, retry=self._retry)
        self._status_label.setText("Cannot connect to the sigmatch service.")
        self._status_label.setToolTip(problem.details)

    # -- event batching ------------------------------------------------------

    def _queue_event(self, row: LiveEventRow) -> None:
        if self._closing:
            return
        self._pending.append(row)
        self._total_events += 1
        self._total_matches += row.match_count
        if len(self._pending) > MAX_PENDING_EVENTS:
            self._trim_pending()
        if not self._first_event_seen:
            self._first_event_seen = True
            self._status_label.setText(
                "Live - following Microsoft-Windows-Sysmon/Operational."
            )
        if self._notify_checkbox.isChecked():
            self._notify_high_critical(row)

    def _trim_pending(self) -> None:
        drop = _overflow_indices(
            self._pending, MAX_PENDING_EVENTS, MAX_PENDING_EVENTS
        )
        if drop:
            self._pending[:] = [
                row
                for index, row in enumerate(self._pending)
                if index not in drop
            ]

    def _flush_events(self) -> None:
        if self._closing:
            return
        if not self._pending:
            self._update_totals()
            return

        scrollbar = self._table.verticalScrollBar()
        at_bottom = scrollbar.value() >= scrollbar.maximum() - 2
        batch = self._pending[:1000]
        del self._pending[:1000]
        self._model.append_rows(batch)
        if at_bottom:
            self._table.scrollToBottom()
        self._update_totals()

    def _update_totals(self) -> None:
        rules_text = (
            _format_count(self._rules_count) if self._rules_count else "-"
        )
        text = (
            f"Rules {rules_text}  |  Events {_format_count(self._total_events)}  |  "
            f"Matches {_format_count(self._total_matches)}"
        )
        if self._totals_label.text() != text:
            self._totals_label.setText(text)
        tooltip = (
            "Counts include every event seen since this window opened. "
            "The table keeps the most recent "
            f"{_format_count(self._model.max_rows)} events that matched no rule, "
            f"plus up to {_format_count(self._model.max_matched_rows)} matched events "
            "(oldest dropped first)."
        )
        if self._totals_label.toolTip() != tooltip:
            self._totals_label.setToolTip(tooltip)

    # -- details pane --------------------------------------------------------

    @pyqtSlot(QModelIndex, QModelIndex)
    def _current_row_changed(
        self, current: QModelIndex, _previous: QModelIndex
    ) -> None:
        if not current.isValid():
            self._clear_details()
            return
        source_index = self._proxy.mapToSource(current)
        row = self._model.row_at(source_index.row())
        if row is None:
            self._clear_details()
            return
        self._show_details(row)

    def _clear_details(self) -> None:
        self._details_stack.setCurrentIndex(0)
        self._tabs.setTabText(0, "Matched rules")
        self._fields_view.setRowCount(0)
        self._rules_view.clear()
        self._raw_view.clear()
        self._detail_header.setText("Select an event")
        self._detail_meta.clear()

    def _show_details(self, row: LiveEventRow) -> None:
        event = row.event
        self._detail_header.setText(
            f"Event {event.event_id} - {event_type_name(event.event_id)}"
        )
        meta_parts = []
        timestamp = _local_timestamp(event)
        if timestamp:
            meta_parts.append(f"{timestamp} (local)")
        if event.record_id is not None:
            meta_parts.append(f"Record {event.record_id}")
        if event.computer:
            meta_parts.append(event.computer)
        meta_parts.append(event.channel)
        self._detail_meta.setText("  |  ".join(meta_parts))

        self._tabs.setTabText(0, f"Matched rules ({row.match_count})")
        self._rules_view.setHtml(self._rules_html(row))

        self._fields_view.setRowCount(0)
        items = list(event.data.items())
        self._fields_view.setRowCount(len(items))
        for index, (name, value) in enumerate(items):
            name_item = QTableWidgetItem(name)
            value_item = QTableWidgetItem(value)
            value_item.setToolTip(value)
            self._fields_view.setItem(index, 0, name_item)
            self._fields_view.setItem(index, 1, value_item)

        self._raw_view.setPlainText(render_event_xml(event))
        self._details_stack.setCurrentIndex(1)

    def _rules_html(self, row: LiveEventRow) -> str:
        if not row.rules:
            return (
                "<h3>No Sigma rule matched this event.</h3>"
                "<p>The event is still shown so you can inspect the live Sysmon "
                "telemetry. Rules are evaluated as the event is received.</p>"
            )

        muted = self.palette().color(QPalette.ColorRole.PlaceholderText).name()
        parts = [f"<h3>{len(row.rules)} rule(s) matched this event</h3>"]
        for rule in rules_by_severity(row.rules):
            level = rule.level.lower()
            color = LEVEL_HTML_COLOR.get(level, "#6b6b6b")
            description = html.escape(rule.description or "No description.")
            tags = ", ".join(html.escape(tag) for tag in rule.tags) or "-"
            references = (
                "<br>".join(
                    html.escape(reference) for reference in rule.references
                )
                or "-"
            )
            category = html.escape(rule.category or "generic")
            status = html.escape(rule.status or "unknown")
            parts.append(
                '<div style="margin-bottom:14px;">'
                f'<p style="margin:0 0 3px 0;"><b>{html.escape(rule.title)}</b> '
                f'<span style="color:{color}; font-weight:600;">'
                f"[{html.escape(level.upper())}]</span></p>"
                f'<p style="margin:0; color:{muted};">Rule {html.escape(rule.id)}'
                f"  |  {status}  |  {category}</p>"
                f"<p>{description}</p>"
                f'<p style="margin:0; color:{muted};">Tags: {tags}<br>'
                f"References: {references}<br>"
                f"File: {html.escape(rule.path)}</p>"
                "</div>"
                f'<hr style="border:0; border-top:1px solid {muted};">'
            )
        return "".join(parts)

    # -- shutdown ------------------------------------------------------------

    def closeEvent(self, event) -> None:
        if not self._closing:
            self._closing = True
            self._flush_timer.stop()
            if self._tray is not None:
                self._tray.hide()
            self._client.stop()
        super().closeEvent(event)


__all__ = [
    "Banner",
    "MainWindow",
    "ProblemDetailsDialog",
    "choose_style_name",
    "load_application_icon",
]
