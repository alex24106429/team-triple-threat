"""GUI tests driven entirely by synthetic IPC payloads.

No Sigma YAML is loaded and no ETW session is started; the window only talks to
a fake ``PipeClient``.
"""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PyQt6")

from PyQt6.QtCore import QObject, Qt, pyqtSignal
from PyQt6.QtWidgets import QApplication, QSystemTrayIcon

from sigmatch_gui.app import _elevate_self, _elevation_command, is_admin
from sigmatch_gui.models import (
    EventTableModel,
    IpcEvent,
    IpcRule,
    LiveEventRow,
    _overflow_indices,
)
from sigmatch_gui.render import event_summary, render_event_xml
from sigmatch_gui.window import MainWindow, choose_style_name, load_application_icon

TS = datetime(2026, 1, 2, 3, 4, 5, 123456, tzinfo=timezone.utc)


class FakeClient(QObject):
    message = pyqtSignal(object)
    connection_changed = pyqtSignal(bool)
    error = pyqtSignal(str)

    def __init__(self):
        super().__init__()
        self.started = 0
        self.stopped = 0
        self.retries = 0
        self.connected = True

    def start(self):
        self.started += 1

    def stop(self):
        self.stopped += 1

    def retry(self):
        self.retries += 1
        return self.connected


@pytest.fixture(scope="session")
def qapp():
    app = QApplication.instance()
    if app is None:
        app = QApplication(["sigmatch-gui-tests"])
    style = choose_style_name()
    if style:
        app.setStyle(style)
    yield app


def _event(event_id: int = 1, **fields) -> IpcEvent:
    return IpcEvent.from_payload(
        {
            "EventID": event_id,
            "EventRecordID": None,
            "UtcTime": TS.isoformat(),
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "Provider": "Microsoft-Windows-Sysmon",
            "Computer": "TESTHOST",
            "Data": {name: str(value) for name, value in fields.items()},
        }
    )


def _process_event() -> IpcEvent:
    return _event(
        1,
        Image=r"C:\Windows\System32\cmd.exe",
        CommandLine="cmd.exe /c echo gui_test",
        ParentImage=r"C:\Windows\explorer.exe",
        User=r"TESTHOST\win",
    )


def _rule(level: str = "high", title: str = "GUI Test Rule") -> IpcRule:
    return IpcRule(
        title=title,
        id="11111111-1111-1111-1111-111111111111",
        level=level,
        status="test",
        category="process_creation",
        description="Matches cmd.exe from the GUI test.",
        tags=("attack.execution",),
        references=("https://example.test/rule",),
        path=r"C:\rules\gui-test.yml",
    )


def _row(event: IpcEvent | None = None, rules=()) -> LiveEventRow:
    event = event or _process_event()
    return LiveEventRow(event=event, rules=tuple(rules), summary=event_summary(event))


def _rule_payload(rule: IpcRule) -> dict:
    return {
        "title": rule.title,
        "id": rule.id,
        "level": rule.level,
        "status": rule.status,
        "category": rule.category,
        "description": rule.description,
        "tags": list(rule.tags),
        "references": list(rule.references),
        "path": rule.path,
    }


def _event_message(event: IpcEvent, rules=()) -> dict:
    return {
        "type": "event",
        "event": {
            "EventID": event.event_id,
            "EventRecordID": event.record_id,
            "UtcTime": event.timestamp.isoformat() if event.timestamp else None,
            "Channel": event.channel,
            "Provider": event.provider,
            "Computer": event.computer,
            "Data": event.data,
        },
        "rules": [_rule_payload(rule) for rule in rules],
    }


def test_choose_style_uses_windows11_on_windows_11(monkeypatch):
    class WindowsStyles:
        @staticmethod
        def keys():
            return ["windowsvista", "windows11", "Fusion"]

    monkeypatch.setattr("sigmatch_gui.window.QStyleFactory", WindowsStyles)
    monkeypatch.setattr("sigmatch_gui.window._windows_build_number", lambda: 26100)
    assert choose_style_name() == "windows11"


def test_choose_style_uses_windowsvista_on_windows_10(monkeypatch):
    class WindowsStyles:
        @staticmethod
        def keys():
            return ["windowsvista", "windows11", "Fusion"]

    monkeypatch.setattr("sigmatch_gui.window.QStyleFactory", WindowsStyles)
    monkeypatch.setattr("sigmatch_gui.window._windows_build_number", lambda: 19044)
    assert choose_style_name() == "windowsvista"


def test_choose_style_falls_back(monkeypatch):
    class VistaOnly:
        @staticmethod
        def keys():
            return ["windowsvista", "Fusion"]

    monkeypatch.setattr("sigmatch_gui.window.QStyleFactory", VistaOnly)
    monkeypatch.setattr("sigmatch_gui.window._windows_build_number", lambda: 26100)
    assert choose_style_name() == "windowsvista"

    class NoWindowsStyle:
        @staticmethod
        def keys():
            return ["Fusion"]

    monkeypatch.setattr("sigmatch_gui.window.QStyleFactory", NoWindowsStyle)
    assert choose_style_name() is None


def test_banner_retry_and_dismiss(qapp):
    window = MainWindow(FakeClient(), auto_start=False)
    called = []
    try:
        window.show()
        from sigmatch_gui.models import Problem

        window._banner.show_error(
            Problem("Problem", "Message", "Details"),
            retry=lambda: called.append(True),
        )
        qapp.processEvents()
        assert window._banner.kind == "error"
        window._banner._retry_button.click()
        qapp.processEvents()
        assert called == [True]
        assert window._banner.kind == ""

        window._banner.show_warning(
            Problem("Warning", "Message", "Details"), timeout_ms=0
        )
        qapp.processEvents()
        assert window._banner.kind == "warning"
        window._banner._dismiss_button.click()
        qapp.processEvents()
        assert window._banner.kind == ""
    finally:
        window.close()
        qapp.processEvents()


def test_event_summaries():
    process = _event(
        1,
        Image=r"C:\Windows\System32\cmd.exe",
        CommandLine="cmd.exe /c whoami",
    )
    assert event_summary(process) == r"C:\Windows\System32\cmd.exe  cmd.exe /c whoami"

    network = _event(
        3,
        Image=r"C:\tools\agent.exe",
        DestinationIp="192.0.2.10",
        DestinationPort="443",
    )
    assert "agent.exe" in event_summary(network)
    assert "192.0.2.10:443" in event_summary(network)

    registry = _event(
        13,
        TargetObject=r"HKLM\Software\Test\Value",
        Details="DWORD (0x00000001)",
    )
    assert "HKLM" in event_summary(registry)
    assert "DWORD" in event_summary(registry)

    dns = _event(22, QueryName="example.test", QueryResults="192.0.2.1")
    assert "example.test" in event_summary(dns)
    assert "192.0.2.1" in event_summary(dns)

    empty = _event(99)
    assert event_summary(empty) == "(no event data)"


def test_render_event_xml():
    event = _event(
        10,
        Image=r"C:\Windows\System32\taskmgr.exe",
        GrantedAccess="0x1410",
        CallTrace=r"C:\Windows\SYSTEM32\ntdll.dll+9dab4",
    )
    rendered = render_event_xml(event)
    assert rendered.startswith("<Event ")
    assert "EventRecordID" not in rendered  # ETW has none
    assert "<EventID>10</EventID>" in rendered
    assert 'Name="CommandLine"' not in rendered
    assert 'Name="GrantedAccess"' in rendered and ">0x1410</Data>" in rendered


def test_table_model_rows_and_cap(qapp):
    first = _row(_event(1, Image="one.exe"))
    second = _row(_event(11, TargetFilename="C:/temp/x.txt"))
    third = _row(_event(3, Image="three.exe"))
    model = EventTableModel(max_rows=2)
    model.append_rows([first])
    model.append_rows([second, third])
    assert model.rowCount() == 2
    assert model.row_at(0) is second
    assert model.row_at(1) is third
    assert model.data(model.index(0, 4)) == ""
    assert model.data(model.index(0, 3)) == "-"
    assert "No Sigma rule matched" in model.data(
        model.index(0, 0), role=Qt.ItemDataRole.ToolTipRole
    )


def test_table_model_keeps_matched_rows_when_trimming(qapp):
    matched = _row(_process_event(), [_rule()])
    first = _row(_event(1, Image="one.exe"))
    second = _row(_event(11, TargetFilename="x.txt"))
    third = _row(_event(3, Image="three.exe"))
    model = EventTableModel(max_rows=2)
    model.append_rows([matched, first])
    model.append_rows([second, third])
    assert model.rowCount() == 3
    assert [model.row_at(index) for index in range(3)] == [matched, second, third]
    assert model.row_at(0).match_count == 1


def test_table_model_trim_keeps_matches_from_a_single_batch(qapp):
    matched = _row(_process_event(), [_rule()])
    incoming = [matched] + [
        _row(_event(1, Image=f"{name}.exe"))
        for name in ("b", "c", "d", "e")
    ]
    model = EventTableModel(max_rows=2)
    model.append_rows(incoming)
    assert model.rowCount() == 3
    assert model.row_at(0) is matched
    assert model.row_at(1) is incoming[-2]
    assert model.row_at(2) is incoming[-1]


def test_table_model_matched_rows_safety_valve(qapp):
    matched = [
        _row(_event(1, Image=f"{name}.exe"), [_rule()])
        for name in ("a", "b", "c")
    ]
    model = EventTableModel(max_rows=2, max_matched_rows=2)
    model.append_rows(matched)
    assert model.rowCount() == 2
    assert model.row_at(0) is matched[1]
    assert model.row_at(1) is matched[2]


def test_overflow_indices_drops_oldest_unmatched_first(qapp):
    rules = (_rule(),)
    rows = [
        _row(_event(1, Image="0.exe")),
        _row(_event(1, Image="1.exe"), rules),
        _row(_event(1, Image="2.exe")),
        _row(_event(1, Image="3.exe")),
        _row(_event(1, Image="4.exe"), rules),
        _row(_event(1, Image="5.exe")),
    ]
    assert _overflow_indices(rows, 2, 10) == {0, 2}
    assert _overflow_indices(rows, 10, 1) == {1}
    assert _overflow_indices(rows, 10, 10) == set()


def test_table_severity_styling(qapp):
    model = EventTableModel()
    model.append_rows([_row(_process_event(), [_rule()])])
    index = model.index(0, 4)
    background = model.data(index, Qt.ItemDataRole.BackgroundRole)
    foreground = model.data(index, Qt.ItemDataRole.ForegroundRole)
    assert background is not None and background.name() == "#d83b01"
    assert foreground is not None and foreground.name() == "#ffffff"
    assert model.data(index, Qt.ItemDataRole.DisplayRole) == "High"
    assert model.data(model.index(0, 3), Qt.ItemDataRole.DisplayRole) == "1"


def test_application_and_notification_icons(qapp):
    icon = load_application_icon()
    assert not icon.isNull()

    window = MainWindow(FakeClient(), auto_start=False)
    try:
        assert not window.windowIcon().isNull()
        assert window._tray is not None
        assert not window._tray.icon().isNull()
        assert window._tray.icon().cacheKey() == window.windowIcon().cacheKey()

        class FakeTray:
            def __init__(self):
                self.calls = []

            def showMessage(self, *args):
                self.calls.append(args)

        fake = FakeTray()
        original_tray = window._tray
        original_available = window._tray_available
        window._tray = fake
        window._tray_available = True
        window._notify_checkbox.setChecked(True)
        window._show_notification("High", "High message", False)
        window._show_notification("Critical", "Critical message", True)
        assert fake.calls[0][2] == QSystemTrayIcon.MessageIcon.Warning
        assert fake.calls[1][2] == QSystemTrayIcon.MessageIcon.Critical
        window._tray = original_tray
        window._tray_available = original_available
    finally:
        window.close()
        qapp.processEvents()


def test_filter_checkboxes_defaults(qapp):
    window = MainWindow(FakeClient(), auto_start=False)
    try:
        assert window._matched_only_checkbox.isChecked() is False
        assert window._notify_checkbox.isChecked() is True
        assert window._proxy.matched_only is False
    finally:
        window.close()
        qapp.processEvents()


def test_matched_only_filter(qapp):
    matched = _row(_process_event(), [_rule()])
    unmatched = _row(_event(11, TargetFilename="C:/temp/x.txt"))

    window = MainWindow(FakeClient(), auto_start=False)
    try:
        window.show()
        window._ipc_message(_event_message(matched.event, matched.rules))
        window._ipc_message(_event_message(unmatched.event))
        window._flush_events()
        qapp.processEvents()
        assert window._model.rowCount() == 2
        assert window._proxy.rowCount() == 2

        window._matched_only_checkbox.setChecked(True)
        qapp.processEvents()
        assert window._proxy.matched_only is True
        assert window._model.rowCount() == 2
        assert window._proxy.rowCount() == 1
        source_index = window._proxy.mapToSource(window._proxy.index(0, 0))
        assert window._model.row_at(source_index.row()) == matched

        window._table.selectRow(0)
        qapp.processEvents()
        assert window._details_stack.currentIndex() == 1
        assert window._detail_header.text().startswith("Event 1 -")

        extra_unmatched = _row(_event(12, TargetObject=r"HKCU\Test"))
        window._ipc_message(_event_message(extra_unmatched.event))
        window._flush_events()
        qapp.processEvents()
        assert window._proxy.rowCount() == 1

        window._matched_only_checkbox.setChecked(False)
        qapp.processEvents()
        assert window._proxy.matched_only is False
        assert window._proxy.rowCount() == 3
    finally:
        window.close()
        qapp.processEvents()


def test_notifications_for_high_and_critical(qapp):
    event = _process_event()
    high_rule = _rule("high")
    critical_rule = _rule("critical", "Critical Test Rule")
    medium_rule = _rule("medium", "Medium Test Rule")

    calls = []
    window = MainWindow(FakeClient(), auto_start=False)
    try:
        window._show_notification = (
            lambda title, message, critical: calls.append(
                (title, message, critical)
            )
        )
        window._queue_event(_row(event, (medium_rule,)))
        assert calls == []

        window._queue_event(_row(event, (high_rule,)))
        assert len(calls) == 1
        assert calls[0][0] == "High severity Sigma match"
        assert calls[0][2] is False
        assert "GUI Test Rule" in calls[0][1]

        window._queue_event(_row(event, (high_rule, critical_rule)))
        assert len(calls) == 2
        assert calls[1][0] == "Critical Sigma match"
        assert calls[1][2] is True

        window._notify_checkbox.setChecked(False)
        window._queue_event(_row(event, (critical_rule,)))
        assert len(calls) == 2
    finally:
        window.close()
        qapp.processEvents()


def test_notification_click_selects_event(qapp):
    matched = _row(_process_event(), [_rule()])
    unmatched = _row(_event(11, TargetFilename="C:/temp/x.txt"))

    window = MainWindow(FakeClient(), auto_start=False)
    try:
        window.show()
        window._ipc_message(_event_message(matched.event, matched.rules))
        window._ipc_message(_event_message(unmatched.event))
        window._flush_events()
        window._matched_only_checkbox.setChecked(True)
        qapp.processEvents()
        window._last_notification_row = window._model.row_at(
            window._proxy.mapToSource(window._proxy.index(0, 0)).row()
        )
        window._notification_clicked()
        qapp.processEvents()
        assert window._table.currentIndex().isValid()
        assert window._details_stack.currentIndex() == 1
        assert window._detail_header.text().startswith("Event 1 -")
    finally:
        window.close()
        qapp.processEvents()


def test_main_window_shows_event_details(qapp):
    row = _row(_process_event(), [_rule()])
    window = MainWindow(FakeClient(), auto_start=False)
    try:
        window.show()
        window._ipc_message(_event_message(row.event, row.rules))
        window._flush_events()
        window._table.selectRow(0)
        qapp.processEvents()

        assert window._details_stack.currentIndex() == 1
        assert window._detail_header.text().startswith("Event 1 -")
        assert window._tabs.tabText(0) == "Matched rules (1)"
        assert "GUI Test Rule" in window._rules_view.toPlainText()
        assert window._fields_view.rowCount() >= 4
        assert "<Event" in window._raw_view.toPlainText()

        from sigmatch_gui.models import Problem

        window._banner.show_error(
            Problem("Test problem", "Helpful text", "Technical details"),
            retry=lambda: None,
        )
        qapp.processEvents()
        assert window._banner.kind == "error"
        assert window._banner.isVisible()
        assert window._banner._title.text() == "Test problem"
    finally:
        window.close()
        qapp.processEvents()
    assert window._closing


def test_hello_progress_status_and_error_banner(qapp):
    client = FakeClient()
    window = MainWindow(client, auto_start=False)
    try:
        window._ipc_message(
            {
                "type": "hello",
                "state": "loading",
                "rules_count": 0,
                "files_scanned": 0,
                "total_events": 0,
                "total_matches": 0,
            }
        )
        assert window._banner.kind == "loading"
        assert window._state == "loading"

        window._ipc_message(
            {
                "type": "progress",
                "stage": "loading",
                "current": 5,
                "total": 10,
                "path": "C:/rules/rule.yml",
            }
        )
        assert window._banner.kind == "loading"
        assert "5 of 10" in window._banner._detail.text()

        window._ipc_message(
            {
                "type": "hello",
                "state": "running",
                "rules_count": 42,
                "files_scanned": 10,
                "total_events": 7,
                "total_matches": 2,
            }
        )
        assert window._banner.kind == ""
        assert window._rules_count == 42
        assert "Rules 42" in window._totals_label.text()

        window._ipc_message(
            {
                "type": "hello",
                "state": "error",
                "error": {
                    "title": "Service failed",
                    "message": "No rules",
                    "details": "details",
                },
            }
        )
        assert window._banner.kind == "error"
        assert window._banner._title.text() == "Service failed"
        window._banner._retry_button.click()
        assert client.retries == 1
    finally:
        window.close()
        qapp.processEvents()


def test_hello_zero_totals_reset_stale_counts(qapp):
    client = FakeClient()
    window = MainWindow(client, auto_start=False)
    try:
        window._total_events = 99
        window._total_matches = 42
        window._ipc_message(
            {
                "type": "hello",
                "state": "running",
                "rules_count": 1,
                "files_scanned": 1,
                "total_events": 0,
                "total_matches": 0,
            }
        )
        assert window._total_events == 0
        assert window._total_matches == 0
        assert "Events 0" in window._totals_label.text()
        assert "Matches 0" in window._totals_label.text()
    finally:
        window.close()
        qapp.processEvents()


def test_retry_while_disconnected_reconnects(qapp):
    client = FakeClient()
    client.connected = False
    window = MainWindow(client, auto_start=False)
    try:
        window._retry()
        assert client.started == 1
        assert "Reconnecting" in window._banner._title.text()
    finally:
        window.close()
        qapp.processEvents()


def test_client_error_and_disconnect_show_retry(qapp):
    client = FakeClient()
    window = MainWindow(client, auto_start=False)
    try:
        client.error.emit("cannot connect to the sigmatch pipe")
        qapp.processEvents()
        assert window._banner.kind == "error"
        assert "Cannot connect" in window._banner._title.text()

        client.connection_changed.emit(False)
        qapp.processEvents()
        assert "lost" in window._banner._title.text().lower()
        window._banner._retry_button.click()
        assert client.retries == 1
    finally:
        window.close()
        qapp.processEvents()


def test_auto_start_starts_the_client(qapp):
    client = FakeClient()
    window = MainWindow(client, auto_start=True)
    try:
        qapp.processEvents()
        assert client.started >= 1
    finally:
        window.close()
        qapp.processEvents()
    assert client.stopped >= 1


def test_elevation_command_quotes_paths():
    executable, parameters, cwd = _elevation_command(["--pipe-name", r"\\.\pipe\x"])
    assert executable == sys.executable
    assert "sigmatch-gui.py" in parameters or "-m sigmatch_gui" in parameters
    assert "sigmatch-gui" in parameters or "sigmatch_gui" in parameters
    assert "--elevation-attempted" in parameters
    assert cwd == os.getcwd()


def test_elevation_success_and_cancel(monkeypatch):
    messages = []
    monkeypatch.setattr(
        "sigmatch_gui.app._native_message",
        lambda text, **kwargs: messages.append(text),
    )

    monkeypatch.setattr(
        "sigmatch_gui.app._shell_execute_runas", lambda *args: (42, 0)
    )
    assert _elevate_self(["--pipe-name", r"\\.\pipe\x"]) is True
    assert messages == []

    monkeypatch.setattr(
        "sigmatch_gui.app._shell_execute_runas", lambda *args: (0, 1223)
    )
    assert _elevate_self(["--pipe-name", r"\\.\pipe\x"]) is False
    assert "cancelled" in messages[-1].lower()
    assert "administrator" in messages[-1].lower()

    monkeypatch.setattr(
        "sigmatch_gui.app._shell_execute_runas", lambda *args: (0, 5)
    )
    assert _elevate_self(["--pipe-name", r"\\.\pipe\x"]) is False
    assert "denied" in messages[-1].lower()


@pytest.mark.skipif(
    sys.platform != "win32" or not is_admin(),
    reason="named-pipe client verification requires Windows and administrator rights",
)
def test_service_rejects_wrong_gui_image(qapp, tmp_path, caplog):
    from sigmatch.ipc import PipeServer
    from sigmatch_gui.client import PipeClient

    pipe_name = r"\\.\pipe\sigmatch-reject-" + uuid.uuid4().hex
    logger = __import__("logging").getLogger("reject-test")
    caplog.set_level("WARNING", logger="reject-test")
    server = PipeServer(
        pipe_name=pipe_name,
        allowed_gui_exe=r"C:\Windows\System32\notepad.exe",
        verify_signature=False,
        allow_dev_gui=False,
        logger=logger,
    )
    server.start()
    client = PipeClient(pipe_name, allow_elevated_server=True)
    messages = []
    errors = []
    client.message.connect(messages.append)
    client.error.connect(errors.append)
    client.start()
    try:
        deadline = time.monotonic() + 4
        while time.monotonic() < deadline and not any(
            "does not match" in record.message for record in caplog.records
        ):
            qapp.processEvents()
            time.sleep(0.05)
        assert messages == [], messages
        assert any("does not match" in record.message for record in caplog.records)
    finally:
        client.stop()
        server.close()


@pytest.mark.skipif(
    sys.platform != "win32" or not is_admin(),
    reason="named-pipe worker-thread handle test requires Windows and administrator rights",
)
def test_pipe_server_releases_worker_thread_handles(qapp, tmp_path):
    from sigmatch.ipc import PipeServer
    from sigmatch_gui.client import PipeClient

    pipe_name = r"\\.\pipe\sigmatch-threads-" + uuid.uuid4().hex
    token_path = tmp_path / "sub" / "gui.secret"
    server = PipeServer(
        pipe_name=pipe_name,
        allow_dev_gui=True,
        token_path=token_path,
        logger=__import__("logging").getLogger("threads-test"),
    )
    server.start()
    try:
        for _ in range(2):
            client = PipeClient(
                pipe_name,
                token_path=token_path,
                allow_elevated_server=True,
            )
            messages = []
            client.message.connect(messages.append)
            client.start()
            deadline = time.monotonic() + 4
            while time.monotonic() < deadline and not messages:
                qapp.processEvents()
                time.sleep(0.05)
            assert messages
            client.stop()
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                qapp.processEvents()
                if not {"writer", "reader"} & set(server._thread_handles):
                    break
                time.sleep(0.05)
            assert not {"writer", "reader"} & set(server._thread_handles)
    finally:
        server.close()


def _etw_available() -> bool:
    import importlib.util

    return importlib.util.find_spec("pyetwkit") is not None


@pytest.mark.skipif(
    os.environ.get("SIGMATCH_RUN_LIVE_TESTS") != "1"
    or not is_admin()
    or not _etw_available(),
    reason="set SIGMATCH_RUN_LIVE_TESTS=1 with an elevated shell, pyetwkit and Sysmon",
)
def test_live_window_end_to_end(qapp, tmp_path):
    from sigmatch.ipc import PipeServer
    from sigmatch.monitor import Monitor
    from sigmatch.rules import RuleSet, load_rules
    from sigmatch.sources import EtwSource
    from sigmatch_gui.client import PipeClient

    live_rules = (
        Path(__file__).resolve().parents[2] / "sigmatch" / "tests" / "live_rules"
    )
    if not live_rules.is_dir():
        pytest.skip("live rule fixtures are not available")

    pipe_name = r"\\.\pipe\sigmatch-e2e-" + str(os.getpid())
    token_path = tmp_path / "gui.secret"
    result = load_rules([live_rules], use_cache=False)
    assert result.rules, result.errors

    server = PipeServer(
        pipe_name=pipe_name,
        allow_dev_gui=True,
        token_path=token_path,
        logger=__import__("logging").getLogger("e2e"),
    )
    server.start()
    stop = threading.Event()
    monitor = Monitor(
        EtwSource(stop_event=stop),
        RuleSet(result.rules),
        [],
        ipc=server,
        stop_event=stop,
    )
    monitor_thread = threading.Thread(target=monitor.run, daemon=True)
    monitor_thread.start()

    client = PipeClient(
        pipe_name,
        token_path=token_path,
        allow_elevated_server=True,
    )
    window = MainWindow(client, auto_start=True)
    window._notify_checkbox.setChecked(False)
    last_trigger = 0.0
    matched_row = None
    try:
        window.show()
        deadline = time.monotonic() + 25
        while time.monotonic() < deadline:
            qapp.processEvents()
            now = time.monotonic()
            if now - last_trigger >= 0.7:
                last_trigger = now
                subprocess.Popen(
                    ["cmd.exe", "/c", "echo", "sigmatch_live_marker"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            for index in range(window._model.rowCount()):
                row = window._model.row_at(index)
                if row is not None and row.match_count:
                    matched_row = index
                    break
            if matched_row is not None:
                break
            if window._banner.kind == "error":
                pytest.fail(
                    window._banner._title.text()
                    + " | "
                    + window._banner._detail.text()
                )
            time.sleep(0.02)

        assert matched_row is not None, "no matched live Sysmon event arrived"
        window._table.selectRow(matched_row)
        qapp.processEvents()
        assert window._details_stack.currentIndex() == 1
        assert window._tabs.tabText(0).startswith("Matched rules (")
        assert window._fields_view.rowCount() > 0
        assert window._model.row_at(matched_row).match_count >= 1
        assert "Live" in window._status_label.text()
    finally:
        window.close()
        qapp.processEvents()
        stop.set()
        monitor_thread.join(timeout=10)
        server.close()
