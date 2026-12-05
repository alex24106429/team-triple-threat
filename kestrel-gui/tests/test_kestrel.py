"""Offscreen PyQt6 tests for Kestrel GUI.

The tests use synthetic IPC payloads and a FakeClient; no sigmatch engine,
PyYAML, pyetwkit, pywin32 or ETW is required.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PyQt6")

from PyQt6.QtCore import QObject, pyqtSignal
from PyQt6.QtWidgets import QApplication, QSystemTrayIcon

from kestrel_gui import __version__
from kestrel_gui.app import SingleInstance, _elevate_self, _elevation_command
from kestrel_gui.models import (
    MAX_ALERTS,
    AlertFeedModel,
    AlertItem,
    IpcEvent,
    ServiceState,
)
from kestrel_gui.render import (
    detail_fields,
    event_summary,
    event_type_name,
    format_alert_text,
    relative_time,
)
from kestrel_gui.window import (
    ACCENT_AMBER,
    ACCENT_GREEN,
    ACCENT_RED,
    AlertCard,
    KestrelWindow,
    StatusCard,
    _tray_tooltip,
    choose_style_name,
    load_application_icon,
    load_tray_icon,
)

TS = datetime(2026, 1, 2, 3, 4, 5, 123456, tzinfo=timezone.utc)


class FakeClient(QObject):
    message = pyqtSignal(object)
    connection_changed = pyqtSignal(bool)
    error = pyqtSignal(str)

    def __init__(self) -> None:
        super().__init__()
        self.started = 0
        self.stopped = 0
        self.retries = 0
        self.connected = False

    def start(self) -> None:
        self.started += 1

    def stop(self) -> None:
        self.stopped += 1

    def retry(self) -> bool:
        self.retries += 1
        return self.connected


class FakeTray:
    def __init__(self) -> None:
        self.calls: list[tuple] = []
        self.icon = load_tray_icon("ok")
        self.tooltip = ""

    def showMessage(self, *args) -> None:
        self.calls.append(args)

    def setIcon(self, icon) -> None:
        self.icon = icon

    def setToolTip(self, tooltip: str) -> None:
        self.tooltip = tooltip


@pytest.fixture(scope="session")
def qapp():
    app = QApplication.instance()
    if app is None:
        app = QApplication(["kestrel-tests"])
    style = choose_style_name()
    if style:
        app.setStyle(style)
    yield app


def _event_payload(event_id: int = 1, **fields) -> dict:
    return {
        "EventID": event_id,
        "EventRecordID": None,
        "UtcTime": TS.isoformat(),
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "Provider": "Microsoft-Windows-Sysmon",
        "Computer": "TESTHOST",
        "Data": {name: str(value) for name, value in fields.items()},
    }


def _process_event() -> dict:
    return _event_payload(
        1,
        Image=r"C:\Windows\System32\cmd.exe",
        CommandLine="cmd.exe /c echo kestrel_test",
        ParentImage=r"C:\Windows\explorer.exe",
        User=r"TESTHOST\win",
    )


def _rule_payload(level: str = "high", title: str = "Kestrel Test Rule", rid: str = "") -> dict:
    return {
        "title": title,
        "id": rid or f"rule-{title}-{level}",
        "level": level,
        "status": "test",
        "category": "process_creation",
        "description": "Matches cmd.exe from the Kestrel test.",
        "tags": ["attack.execution"],
        "references": ["https://example.test/rule"],
        "path": r"C:\rules\kestrel-test.yml",
    }


def _message(event: dict, rules=()) -> dict:
    return {
        "type": "event",
        "event": event,
        "rules": list(rules),
    }


def _alert(level: str = "high", title: str = "Kestrel Test Rule") -> AlertItem:
    alert = AlertItem.from_payload(
        _process_event(),
        [_rule_payload(level, title)],
    )
    assert alert is not None
    return alert


def test_version_and_icon_assets(qapp):
    assert __version__
    assert not load_application_icon().isNull()
    for state in ("ok", "loading", "alert", "error"):
        assert not load_tray_icon(state).isNull()


def test_strict_dependency_boundary(qapp):
    # Use a subprocess so this test is also meaningful when the full repository
    # suite (which imports sigmatch) runs in the same pytest process.
    project_root = Path(__file__).resolve().parents[1]
    code = """
import sys
import kestrel_gui
import kestrel_gui.app
import kestrel_gui.client
import kestrel_gui.models
import kestrel_gui.render
import kestrel_gui.window
forbidden = [
    m for m in sys.modules
    if m == "sigmatch" or m.startswith(("sigmatch.", "yaml", "pyetwkit", "win32"))
]
assert not forbidden, f"forbidden imports in kestrel_gui: {forbidden}"
"""
    completed = subprocess.run(
        [sys.executable, "-c", code],
        cwd=project_root,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0, completed.stderr


def test_choose_style_windows_11_and_fallback(monkeypatch):
    class WindowsStyles:
        @staticmethod
        def keys():
            return ["windowsvista", "windows11", "Fusion"]

    monkeypatch.setattr("kestrel_gui.window.QStyleFactory", WindowsStyles)
    monkeypatch.setattr("kestrel_gui.window._windows_build_number", lambda: 26100)
    assert choose_style_name() == "windows11"

    monkeypatch.setattr("kestrel_gui.window._windows_build_number", lambda: 19044)
    assert choose_style_name() == "windowsvista"

    class NoWindowsStyle:
        @staticmethod
        def keys():
            return ["Fusion"]

    monkeypatch.setattr("kestrel_gui.window.QStyleFactory", NoWindowsStyle)
    assert choose_style_name() is None


def test_event_names_summaries_and_detail_fields():
    process = IpcEvent.from_payload(_process_event())
    assert event_type_name(1) == "Process Create"
    assert event_type_name(3) == "Network Connection"
    assert event_type_name(22) == "DNS Query"
    assert "cmd.exe /c echo kestrel_test" in event_summary(process)
    fields = detail_fields(process)
    names = [name for name, _ in fields]
    assert names[:4] == ["Image", "CommandLine", "ParentImage", "User"]

    network = IpcEvent.from_payload(
        _event_payload(
            3,
            Image=r"C:\tools\agent.exe",
            DestinationIp="198.51.100.1",
            DestinationPort="443",
            DestinationHostname="evil.test",
        )
    )
    assert "evil.test:443" in event_summary(network)
    assert [name for name, _ in detail_fields(network)][:4] == [
        "Image",
        "DestinationIp",
        "DestinationPort",
        "DestinationHostname",
    ]

    registry = IpcEvent.from_payload(
        _event_payload(
            13,
            TargetObject=r"HKLM\Software\Test\Value",
            Details="DWORD (0x00000001)",
            Image=r"C:\Windows\regedit.exe",
        )
    )
    assert "HKLM" in event_summary(registry)
    assert [name for name, _ in detail_fields(registry)][:3] == [
        "TargetObject",
        "Details",
        "Image",
    ]

    dns = IpcEvent.from_payload(
        _event_payload(
            22,
            QueryName="example.test",
            QueryResults="192.0.2.1",
            Image=r"C:\Windows\System32\nslookup.exe",
        )
    )
    assert "example.test" in event_summary(dns)
    assert [name for name, _ in detail_fields(dns)][:3] == [
        "QueryName",
        "QueryResults",
        "Image",
    ]


def test_relative_time():
    now = datetime(2026, 1, 2, 3, 5, tzinfo=timezone.utc)
    assert relative_time(now - timedelta(seconds=2), now=now) == "just now"
    assert relative_time(now - timedelta(seconds=12), now=now) == "12s ago"
    assert relative_time(now - timedelta(minutes=3), now=now) == "3m ago"
    assert relative_time(now - timedelta(hours=2), now=now) == "2h ago"
    assert relative_time(now - timedelta(days=2), now=now) == "2d ago"
    assert relative_time(None) == ""


def test_alert_filtering_and_rule_grouping():
    event = _process_event()
    levels = [
        _rule_payload("informational", "Info"),
        _rule_payload("low", "Low"),
        _rule_payload("medium", "Medium"),
    ]
    assert AlertItem.from_payload(event, levels) is None

    high = AlertItem.from_payload(event, [_rule_payload("high", "High")])
    assert high is not None
    assert high.severity == "high"
    assert high.rule_count == 1
    assert high.title == "High"
    assert not high.acknowledged
    assert "cmd.exe" in high.summary

    grouped = AlertItem.from_payload(
        event,
        [
            _rule_payload("high", "Zeta high"),
            _rule_payload("critical", "Alpha critical"),
            _rule_payload("high", "Beta high"),
            _rule_payload("medium", "Ignored medium"),
        ],
    )
    assert grouped is not None
    assert grouped.severity == "critical"
    assert grouped.rule_count == 3
    assert [rule.title for rule in grouped.rules] == [
        "Alpha critical",
        "Beta high",
        "Zeta high",
    ]
    assert "Ignored medium" not in format_alert_text(grouped)


def test_feed_filters_and_collapses_one_event(qapp):
    feed = AlertFeedModel()
    assert feed.add_event_message(_message(_process_event(), [_rule_payload("medium")])) is None
    assert feed.count == 0
    assert feed.unread_count == 0

    alert = feed.add_event_message(
        _message(
            _process_event(),
            [
                _rule_payload("high", "One"),
                _rule_payload("critical", "Two"),
                _rule_payload("high", "Three"),
            ],
        )
    )
    assert alert is not None
    assert feed.count == 1
    assert feed.alert_at(0) is alert
    assert alert.rule_count == 3
    assert alert.severity == "critical"


def test_feed_is_bounded_newest_first_and_tracks_unread(qapp):
    feed = AlertFeedModel(max_alerts=3)
    alerts = []
    for index in range(5):
        alert = feed.add_event_message(
            _message(_process_event(), [_rule_payload("high", f"Rule {index}")])
        )
        assert alert is not None
        alerts.append(alert)
    assert feed.count == 3
    assert feed.alert_at(0) is alerts[-1]
    assert feed.alert_at(2) is alerts[-3]
    assert feed.unread_count == 3

    assert feed.mark_all_read() == 3
    assert feed.unread_count == 0
    assert all(alert.acknowledged for alert in feed.alerts)

    assert feed.dismiss(alerts[-1]) is True
    assert feed.count == 2
    feed.clear()
    assert feed.count == 0
    assert feed.unread_count == 0


def test_service_state_transitions():
    state = ServiceState()
    assert state.state == "disconnected"
    assert state.display_state == "disconnected"

    state.connecting()
    assert state.state == "connecting"
    assert state.display_state == "connecting"

    state.connected()
    assert state.connection == "connected"
    assert state.state == "connecting"

    state.apply_progress({"stage": "discovering", "current": 3, "total": 0})
    assert state.state == "discovering"
    assert state.display_state == "loading"

    state.apply_progress(
        {"stage": "loading", "current": 420, "total": 1881, "path": "x.yml"}
    )
    assert state.state == "loading"
    assert state.progress_current == 420
    assert state.progress_total == 1881

    state.apply_hello(
        {
            "state": "running",
            "rules_count": 1881,
            "files_scanned": 900,
            "warning": {
                "title": "Rules loaded with warnings.",
                "message": "3 files failed.",
                "details": "details",
            },
        }
    )
    assert state.state == "running"
    assert state.display_state == "running_warning"
    assert state.warning is not None
    assert state.rules_count == 1881

    state.apply_status(
        {
            "state": "error",
            "error": {"title": "Failed", "message": "No rules", "details": "d"},
        }
    )
    assert state.state == "error"
    assert state.display_state == "error"
    assert state.error is not None

    state.disconnected("Service isn't running", "technical")
    assert state.state == "disconnected"
    assert state.display_state == "disconnected"
    assert "running" in state.reason


def test_status_card_mapping(qapp):
    card = StatusCard()
    try:
        assert card.kind == "disconnected"
        assert card.headline_label.text() == "Not connected"
        assert not card.retry_button.isHidden()

        state = ServiceState().connecting()
        card.update_state(state)
        assert card.kind == "connecting"
        assert card.headline_label.text() == "Connecting…"
        assert card.accent == ACCENT_AMBER
        assert not card.progress_bar.isHidden()
        assert card.progress_bar.maximum() == 0

        state.connected().apply_progress(
            {"stage": "loading", "current": 420, "total": 1881}
        )
        card.update_state(state)
        assert card.headline_label.text() == "Starting protection…"
        assert "420 / 1,881" in card.subtitle_label.text()
        assert card.progress_bar.maximum() == 1881
        assert card.progress_bar.value() == 420

        state.apply_hello({"state": "running", "rules_count": 1881})
        card.update_state(state)
        assert card.kind == "running"
        assert card.headline_label.text() == "Protected"
        assert card.accent == ACCENT_GREEN
        assert "1,881 rules" in card.subtitle_label.text()

        state.apply_hello(
            {
                "state": "running",
                "rules_count": 1881,
                "warning": {
                    "title": "Protected with warnings",
                    "message": "3 files failed.",
                    "details": "technical",
                },
            }
        )
        card.update_state(state)
        assert card.kind == "warning"
        assert card.state == "running_warning"
        assert card.headline_label.text() == "Protected (with warnings)"
        assert not card.details_button.isHidden()

        state.apply_status(
            {
                "state": "error",
                "error": {
                    "title": "Service failed",
                    "message": "No rules",
                    "details": "technical",
                },
            }
        )
        card.update_state(state)
        assert card.kind == "error"
        assert card.accent == ACCENT_RED
        assert card.headline_label.text() == "Monitoring stopped"
        assert not card.retry_button.isHidden()
        assert not card.details_button.isHidden()
    finally:
        card.deleteLater()


def test_window_state_machine_and_retry(qapp):
    client = FakeClient()
    window = KestrelWindow(client, auto_start=False)
    try:
        assert window._state == "disconnected"
        window._start_client()
        assert client.started == 1
        assert window._state == "connecting"
        assert window._status_card.headline_label.text() == "Connecting…"

        client.connection_changed.emit(True)
        qapp.processEvents()
        assert window._state == "connecting"

        client.message.emit(
            {
                "type": "hello",
                "state": "loading",
                "rules_count": 0,
                "files_scanned": 0,
            }
        )
        qapp.processEvents()
        assert window._state == "loading"

        client.message.emit(
            {
                "type": "progress",
                "stage": "discovering",
                "current": 4,
                "total": 0,
            }
        )
        qapp.processEvents()
        assert window._state == "discovering"
        assert window._status_card.kind == "loading"

        client.message.emit(
            {
                "type": "progress",
                "stage": "loading",
                "current": 100,
                "total": 200,
            }
        )
        qapp.processEvents()
        assert window._state == "loading"
        assert "100 / 200" in window._status_card.subtitle_label.text()

        client.message.emit(
            {
                "type": "hello",
                "state": "running",
                "rules_count": 1881,
                "warning": {
                    "title": "Rules loaded with warnings.",
                    "message": "3 files failed.",
                    "details": "details",
                },
            }
        )
        qapp.processEvents()
        assert window._state == "running"
        assert window._status_card.kind == "warning"
        assert window._status_card.state == "running_warning"

        client.message.emit(
            {
                "type": "status",
                "state": "error",
                "error": {
                    "title": "Service failed",
                    "message": "No rules",
                    "details": "details",
                },
            }
        )
        qapp.processEvents()
        assert window._state == "error"
        assert window._status_card.kind == "error"

        client.connected = True
        window._status_card.retry_button.click()
        qapp.processEvents()
        assert client.retries == 1
        assert window._state == "connecting"
    finally:
        window._closing = True
        window.close()
        qapp.processEvents()


def test_retry_while_disconnected_starts_client(qapp):
    client = FakeClient()
    client.connected = False
    window = KestrelWindow(client, auto_start=False)
    try:
        window._retry()
        assert client.started == 1
        assert client.retries == 0
        assert window._state == "connecting"
    finally:
        window._closing = True
        window.close()
        qapp.processEvents()


def test_default_alert_cap_and_apply_message(qapp):
    assert MAX_ALERTS == 100
    state = ServiceState()
    state.apply_message({"type": "progress", "stage": "loading", "current": 1, "total": 2})
    assert state.state == "loading"
    state.apply_message({"type": "status", "state": "running", "rules_count": 7})
    assert state.state == "running"
    assert state.rules_count == 7


def test_window_filters_noise_and_renders_cards(qapp):
    client = FakeClient()
    window = KestrelWindow(client, auto_start=False)
    try:
        window._notify_checkbox.setChecked(False)
        window._ipc_message(
            _message(_process_event(), [_rule_payload("informational", "Info")])
        )
        window._ipc_message(
            _message(_process_event(), [_rule_payload("low", "Low")])
        )
        window._ipc_message(
            _message(_process_event(), [_rule_payload("medium", "Medium")])
        )
        qapp.processEvents()
        assert window._feed.count == 0
        assert window._feed_stack.currentWidget() is window._empty_state

        window._ipc_message(
            _message(_process_event(), [_rule_payload("high", "High One")])
        )
        qapp.processEvents()
        assert window._feed.count == 1
        assert window._feed.unread_count == 1
        assert len(window._cards) == 1
        assert window._feed_stack.currentWidget() is window._scroll_area
        assert "Alerts (1)" == window._alerts_label.text()
        assert window._clear_button.isEnabled()

        alert = window._feed.alert_at(0)
        assert alert is not None
        card = window._cards[alert.id]
        assert card.severity_label.text() == "HIGH"
        assert "Process Create" in card.summary_label.text()
        assert not card.expanded
        card.expand_button.click()
        qapp.processEvents()
        assert card.expanded
        assert not card.details_widget.isHidden()

        window._ipc_message(
            _message(
                _process_event(),
                [
                    _rule_payload("critical", "Critical One"),
                    _rule_payload("high", "High Two"),
                ],
            )
        )
        qapp.processEvents()
        assert window._feed.count == 2
        newest = window._feed.alert_at(0)
        assert newest is not None
        assert newest.severity == "critical"
        assert window._cards[newest.id].more_label.text() == "+1 more"

        window.clear_alerts()
        qapp.processEvents()
        assert window._feed.count == 0
        assert not window._cards
        assert not window._clear_button.isEnabled()
    finally:
        window._closing = True
        window.close()
        qapp.processEvents()


def test_notifications_warning_critical_and_burst(qapp):
    window = KestrelWindow(FakeClient(), auto_start=False)
    fake = FakeTray()
    try:
        window._tray = fake
        window._tray_available = True
        window._notify_checkbox.setChecked(True)

        window._ipc_message(
            _message(_process_event(), [_rule_payload("high", "High Rule")])
        )
        qapp.processEvents()
        assert len(fake.calls) == 1
        title, body, icon, _timeout = fake.calls[0]
        assert title == "High alert — Kestrel"
        assert icon == QSystemTrayIcon.MessageIcon.Warning
        assert "High Rule" in body
        assert "Process Create" in body
        assert len(body) <= 220

        # A second alert inside the burst window is buffered.
        window._ipc_message(
            _message(
                _process_event(),
                [_rule_payload("critical", "Critical Rule")],
            )
        )
        qapp.processEvents()
        assert len(fake.calls) == 1
        assert len(window._burst_buffer) == 1

        window._flush_burst()
        assert len(fake.calls) == 2
        title, body, icon, _timeout = fake.calls[1]
        assert title == "Kestrel alerts"
        assert "1 more high/critical alert detected" in body
        assert icon == QSystemTrayIcon.MessageIcon.Critical

        window._notify_checkbox.setChecked(False)
        window._ipc_message(
            _message(_process_event(), [_rule_payload("critical", "Muted")])
        )
        qapp.processEvents()
        assert len(fake.calls) == 2
    finally:
        window._tray = None
        window._closing = True
        window.close()
        qapp.processEvents()


def test_notification_click_expands_alert(qapp):
    window = KestrelWindow(FakeClient(), auto_start=False)
    fake = FakeTray()
    try:
        window._tray = fake
        window._tray_available = True
        window._notify_checkbox.setChecked(False)
        window._ipc_message(
            _message(_process_event(), [_rule_payload("high", "Click Me")])
        )
        qapp.processEvents()
        alert = window._feed.alert_at(0)
        assert alert is not None
        window._last_notification_alert = alert
        window._notification_clicked()
        qapp.processEvents()
        assert window.isVisible()
        card = window._cards[alert.id]
        assert card.expanded
        assert window._feed.unread_count == 0
    finally:
        window._closing = True
        window.close()
        qapp.processEvents()


def test_close_hides_to_tray_and_quit_stops_client(qapp, monkeypatch):
    client = FakeClient()
    window = KestrelWindow(client, auto_start=False)
    try:
        window.show()
        qapp.processEvents()
        window.close()
        qapp.processEvents()
        assert not window.isVisible()
        assert not window._quitting
        assert client.stopped == 0

        quit_calls = []
        monkeypatch.setattr(QApplication, "quit", lambda: quit_calls.append(True))
        window.quit()
        qapp.processEvents()
        assert client.stopped == 1
        assert window._quitting
        assert quit_calls == [True]
    finally:
        window._closing = True
        window.close()
        qapp.processEvents()


def test_tray_tooltips_and_icon_states(qapp):
    assert _tray_tooltip("running", 0, 0) == "Kestrel — Protected (0 alerts)"
    assert _tray_tooltip("running", 2, 2) == (
        "Kestrel — 2 unread high/critical alerts"
    )
    assert _tray_tooltip("running_warning", 0, 0) == (
        "Kestrel — Protected (with warnings)"
    )
    assert _tray_tooltip("connecting", 0, 0) == "Kestrel — Connecting…"
    assert _tray_tooltip("loading", 0, 0) == "Kestrel — Starting protection…"
    assert _tray_tooltip("error", 0, 0) == "Kestrel — Monitoring stopped"
    assert _tray_tooltip("disconnected", 0, 0) == "Kestrel — Not connected"

    window = KestrelWindow(FakeClient(), auto_start=False)
    try:
        controller = window._tray_controller
        fake = FakeTray()
        controller.tray = fake
        controller.update(ServiceState().connecting(), 0, 0, True)
        assert fake.tooltip == "Kestrel — Connecting…"
        controller.update(ServiceState().connecting(), 1, 1, True)
        assert fake.tooltip == "Kestrel — 1 unread high/critical alert"
        assert not fake.icon.isNull()
    finally:
        controller.tray = None
        window._closing = True
        window.close()
        qapp.processEvents()


def test_alert_card_copy_details(qapp):
    alert = _alert("critical", "Copy Rule")
    card = AlertCard(alert)
    try:
        card._copy_details()
        qapp.processEvents()
        clipboard = QApplication.clipboard()
        text = clipboard.text() if clipboard is not None else ""
        if not text:
            pytest.skip("the offscreen platform has no clipboard")
        assert "Copy Rule" in text
        assert "Process Create" in text
        assert "Image" in text
        assert card.copy_button.text() == "Copied"
    finally:
        card.deleteLater()


def test_window_positioning_uses_available_geometry(qapp):
    window = KestrelWindow(FakeClient(), auto_start=False)
    try:
        window.show()
        qapp.processEvents()
        screen = window.screen()
        if screen is None:
            pytest.skip("the offscreen platform has no screen")
        geometry = screen.availableGeometry()
        frame = window.frameGeometry()
        assert geometry.left() <= frame.left()
        assert geometry.top() <= frame.top()
        assert frame.right() <= geometry.right()
        assert frame.bottom() <= geometry.bottom()
    finally:
        window._closing = True
        window.close()
        qapp.processEvents()


def test_elevation_command_and_failure_messages(monkeypatch):
    executable, parameters, cwd = _elevation_command(
        ["--pipe-name", r"\\.\pipe\x"]
    )
    assert executable == sys.executable
    assert "kestrel-gui.py" in parameters or "-m kestrel_gui" in parameters
    assert "--elevation-attempted" in parameters
    assert cwd == os.getcwd()

    messages = []
    monkeypatch.setattr(
        "kestrel_gui.app._native_message",
        lambda text, **kwargs: messages.append(text),
    )
    monkeypatch.setattr(
        "kestrel_gui.app._shell_execute_runas", lambda *args: (42, 0)
    )
    assert _elevate_self(["--pipe-name", r"\\.\pipe\x"]) is True
    assert messages == []

    monkeypatch.setattr(
        "kestrel_gui.app._shell_execute_runas", lambda *args: (0, 1223)
    )
    assert _elevate_self(["--pipe-name", r"\\.\pipe\x"]) is False
    assert "cancelled" in messages[-1].lower()

    monkeypatch.setattr(
        "kestrel_gui.app._shell_execute_runas", lambda *args: (0, 5)
    )
    assert _elevate_self(["--pipe-name", r"\\.\pipe\x"]) is False
    assert "denied" in messages[-1].lower()


def test_single_instance_notifies_primary(qapp):
    import uuid

    name = "sigmatch-kestrel-test-" + uuid.uuid4().hex
    first = SingleInstance(name)
    assert first.acquire() is True
    calls = []
    first.show_requested.connect(lambda: calls.append(True))
    try:
        second = SingleInstance(name)
        assert second.acquire() is False
        assert second.notify_existing() is True
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline and not calls:
            qapp.processEvents()
            time.sleep(0.01)
        assert calls == [True]
    finally:
        first._server.close()


def test_build_argument_parser_defaults():
    from kestrel_gui.app import build_argument_parser

    args = build_argument_parser().parse_args([])
    assert args.pipe_name == r"\\.\pipe\sigmatch"
    assert args.server_account == "S-1-5-18"
    assert args.start_minimized is False
    assert args.allow_elevated_server is False

