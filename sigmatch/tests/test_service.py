"""Tests for the headless Windows service support."""

from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from sigmatch.alerts import Notification
from sigmatch.events import event_from_etw
from sigmatch.service import (
    AlertEngine,
    DesktopNotifier,
    EventLogWriter,
    ServiceConfig,
    ServiceConfigError,
    build_service_config,
    default_alerts_path,
    default_log_path,
    is_sigmatch_service,
    load_service_config,
    normalize_config_paths,
    notification_payload,
    service_config_path,
    write_service_config,
)

pytestmark = pytest.mark.skipif(
    sys.platform != "win32", reason="the Windows service is Windows-only"
)

TS = datetime(2026, 12, 4, 12, 0, 0, 123456, tzinfo=timezone.utc)


def _event():
    return event_from_etw(
        1,
        {
            "Image": r"C:\Windows\System32\cmd.exe",
            "CommandLine": r"cmd.exe /c echo sigmatch_service_marker",
            "User": r"TESTHOST\Administrator",
        },
        TS,
        computer="TESTHOST",
    )


def _rule(level: str = "high", title: str = "Service Test Rule"):
    return SimpleNamespace(
        level=level,
        title=title,
        id="11111111-1111-1111-1111-111111111111",
        status="test",
        path=r"C:\rules\test.yml",
        tags=("attack.execution",),
        references=(),
        description="test rule",
    )


def test_service_config_roundtrip_and_relative_paths(tmp_path):
    config_path = tmp_path / "service.json"
    data = {
        "rules": ["rules"],
        "json_out": "alerts.jsonl",
        "log_file": "service.log",
        "event_source": "sigmatch-test",
        "notify_min_level": "critical",
        "notify_cooldown": 0,
    }
    config = ServiceConfig.from_dict(data, base=tmp_path, service_name="sigmatch-test")
    assert Path(config.rules[0]) == tmp_path / "rules"
    assert Path(config.json_out) == tmp_path / "alerts.jsonl"
    assert Path(config.log_file) == tmp_path / "service.log"
    assert config.event_source == "sigmatch-test"
    assert config.notify_min_level == "critical"

    write_service_config(config_path, config)
    loaded = load_service_config(config_path, "sigmatch-test")
    assert loaded == config


def test_service_config_rejects_bad_levels(tmp_path):
    with pytest.raises(ServiceConfigError):
        ServiceConfig.from_dict({"min_level": "very-high"}, base=tmp_path)
    with pytest.raises(ServiceConfigError):
        ServiceConfig.from_dict({"notify_min_level": "very-high"}, base=tmp_path)
    with pytest.raises(ServiceConfigError):
        ServiceConfig.from_dict({"max_events": 0}, base=tmp_path)


def test_service_identity_guard(monkeypatch):
    monkeypatch.setattr(
        "sigmatch.service.read_service_python_class",
        lambda name: "sigmatch.service.SigmatchService",
    )
    assert is_sigmatch_service("sigmatch")

    monkeypatch.setattr(
        "sigmatch.service.read_service_python_class",
        lambda name: "SomeOther.Service",
    )
    assert not is_sigmatch_service("sigmatch")

    monkeypatch.setattr(
        "sigmatch.service.read_service_python_class",
        lambda name: None,
    )
    assert not is_sigmatch_service("sigmatch")


def test_default_paths_are_machine_wide():
    assert service_config_path().name == "service.json"
    assert default_alerts_path().name == "alerts.jsonl"
    assert default_log_path().name == "service.log"
    assert "sigmatch" in str(service_config_path())
    assert service_config_path("my-svc").name == "service-my-svc.json"


def test_notification_payload_threshold_and_aggregation():
    event = _event()
    medium = _rule("medium", "Medium rule")
    high = _rule("high", "High rule")
    critical = _rule("critical", "Critical rule")

    assert notification_payload([medium], event, "high") is None
    payload = notification_payload([medium, high, critical], event, "high")
    assert payload is not None
    assert payload.critical is True
    assert "Critical Sigma match" in payload.title
    assert "Critical rule" in payload.message
    assert "High rule" in payload.message
    assert "Event 1 - Process Create" in payload.message
    assert "TESTHOST" in payload.message

    medium_payload = notification_payload([medium], event, "medium")
    assert medium_payload is not None
    assert medium_payload.critical is False


class _FakeEventLog:
    def __init__(self):
        self.calls = []

    def ensure_registered(self):
        return True

    def write(self, text, *, level="info", data=None):
        self.calls.append((text, level, data))
        return True


class _FakeNotifier:
    def __init__(self):
        self.calls = []

    def notify(self, notification):
        self.calls.append(notification)
        return 1


def test_alert_engine_writes_json_and_uses_both_sinks(tmp_path):
    event = _event()
    rule = _rule("high")
    config = ServiceConfig(
        rules=[str(tmp_path)],
        json_out=str(tmp_path / "alerts.jsonl"),
        event_log=True,
        event_source="sigmatch-test",
        notify=True,
        notify_min_level="high",
        log_file=str(tmp_path / "service.log"),
    )
    event_log = _FakeEventLog()
    notifier = _FakeNotifier()
    engine = AlertEngine(
        config,
        logging.getLogger("test"),
        event_log=event_log,
        notifier=notifier,
    )
    try:
        assert engine.emit(event, [rule]) == 1
    finally:
        engine.close()

    lines = (tmp_path / "alerts.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    payload = json.loads(lines[0])
    assert payload["event"]["EventID"] == 1
    assert payload["rule"]["title"] == "Service Test Rule"
    assert event_log.calls and event_log.calls[0][1] == "high"
    assert json.loads(event_log.calls[0][2])["rule"]["id"] == rule.id
    assert len(notifier.calls) == 1
    assert "Service Test Rule" in notifier.calls[0].message


def test_alert_engine_ignores_low_levels_for_notification(tmp_path):
    event = _event()
    low = _rule("low", "Low rule")
    config = ServiceConfig(
        rules=[str(tmp_path)],
        json_out=str(tmp_path / "alerts.jsonl"),
        event_log=False,
        notify=True,
        notify_min_level="high",
        log_file=str(tmp_path / "service.log"),
    )
    notifier = _FakeNotifier()
    engine = AlertEngine(
        config,
        logging.getLogger("test"),
        event_log=_FakeEventLog(),
        notifier=notifier,
    )
    try:
        assert engine.emit(event, [low]) == 1
    finally:
        engine.close()
    assert notifier.calls == []
    assert (tmp_path / "alerts.jsonl").read_text(encoding="utf-8").strip()


def test_desktop_notifier_cooldown(monkeypatch):
    calls = []
    monkeypatch.setattr(
        "sigmatch.service.send_desktop_message",
        lambda title, message, **kwargs: calls.append((title, message)) or 1,
    )
    notifier = DesktopNotifier(enabled=True, cooldown=60)
    notification = Notification("title", "message", False)
    assert notifier.notify(notification) == 1
    assert notifier.notify(notification) == 0
    assert len(calls) == 1

    no_cooldown = DesktopNotifier(enabled=True, cooldown=0)
    assert no_cooldown.notify(notification) == 1
    assert no_cooldown.notify(notification) == 1
    assert len(calls) == 3


def test_event_log_writer_maps_levels(monkeypatch):
    calls = []

    class FakeEventLogUtil:
        @staticmethod
        def ReportEvent(source, event_id, **kwargs):
            calls.append((source, event_id, kwargs))

    monkeypatch.setattr("sigmatch.service.win32evtlogutil", FakeEventLogUtil)
    writer = EventLogWriter("sigmatch-test", enabled=True)
    assert writer.write("high alert", level="high", data=b"{}")
    assert writer.write("info message", level="info")
    assert writer.write("error message", level="error")
    assert [call[1] for call in calls] == [1, 2, 3]
    assert calls[0][2]["eventType"] == 1  # EVENTLOG_ERROR_TYPE
    assert calls[1][2]["eventType"] == 4  # EVENTLOG_INFORMATION_TYPE
    assert calls[2][2]["eventType"] == 1


def test_build_service_config_uses_absolute_paths(tmp_path, monkeypatch):
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "rule.yml").write_text(
        """title: Service rule
id: 22222222-2222-2222-2222-222222222222
status: test
level: high
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\cmd.exe'
  condition: selection
""",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    args = SimpleNamespace(
        rules=[[str(rules)]],
        all_rule_sets=False,
        min_level=None,
        status=None,
        json_out="alerts.jsonl",
        no_event_log=False,
        notify_level="high",
        notify_cooldown=0,
        no_notify=False,
        log_file="service.log",
        log_level="INFO",
        max_events=None,
        channel="Microsoft-Windows-Sysmon/Operational",
    )
    config = build_service_config(args, "sigmatch-test")
    assert Path(config.rules[0]).is_absolute()
    assert Path(config.json_out).is_absolute()
    assert Path(config.log_file).is_absolute()
    assert config.notify_min_level == "high"


def _integration_enabled() -> bool:
    return os.environ.get("SIGMATCH_RUN_SERVICE_TEST") == "1"


@pytest.mark.skipif(
    not _integration_enabled(),
    reason="set SIGMATCH_RUN_SERVICE_TEST=1 to install a temporary Windows service",
)
def test_windows_service_end_to_end(tmp_path):
    """Install, start, alert, restart and remove a temporary service."""

    from sigmatch.service import is_admin, service_exists

    if not is_admin():
        pytest.skip("service integration test requires administrator rights")

    service_name = f"sigmatch-test-{os.getpid()}"
    rules = Path(__file__).resolve().parent / "live_rules"
    alerts = tmp_path / "alerts.jsonl"
    log = tmp_path / "service.log"
    config = tmp_path / "service.json"
    base = [
        sys.executable,
        "-m",
        "sigmatch",
        "service",
    ]
    common = ["--service-name", service_name]
    try:
        install = subprocess.run(
            [
                *base,
                "install",
                *common,
                "--no-start",
                "--config",
                str(config),
                "--rules",
                str(rules),
                "--json-out",
                str(alerts),
                "--log-file",
                str(log),
                "--notify-level",
                "high",
                "--notify-cooldown",
                "0",
                "--no-notify",
                "--startup",
                "manual",
            ],
            cwd=Path(__file__).resolve().parents[1],
            text=True,
            capture_output=True,
            timeout=120,
        )
        assert install.returncode == 0, install.stdout + install.stderr
        assert service_exists(service_name)

        start = subprocess.run(
            [*base, "start", *common],
            text=True,
            capture_output=True,
            timeout=60,
        )
        assert start.returncode == 0, start.stdout + start.stderr

        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if log.is_file() and "Monitoring" in log.read_text(encoding="utf-8"):
                break
            time.sleep(0.25)
        else:
            pytest.fail("service did not start monitoring")

        marker = tmp_path / "sigmatch_live_marker_service.txt"
        marker.write_text("sigmatch_live_marker", encoding="utf-8")
        subprocess.run(
            ["cmd.exe", "/c", "echo", "sigmatch_live_marker"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=30,
        )
        deadline = time.monotonic() + 20
        payloads = []
        while time.monotonic() < deadline:
            if alerts.is_file() and alerts.stat().st_size > 0:
                payloads = [
                    json.loads(line)
                    for line in alerts.read_text(encoding="utf-8").splitlines()
                    if line.strip()
                ]
                if any(
                    item["rule"]["id"]
                    in {
                        "10000000-0000-0000-0000-000000000001",
                        "10000000-0000-0000-0000-000000000002",
                    }
                    for item in payloads
                ):
                    break
            time.sleep(0.25)
        else:
            pytest.fail("service did not write a process-create or file-create alert")

        assert any(
            item["rule"]["id"]
            in {
                "10000000-0000-0000-0000-000000000001",
                "10000000-0000-0000-0000-000000000002",
            }
            for item in payloads
        )

        restart = subprocess.run(
            [*base, "restart", *common],
            text=True,
            capture_output=True,
            timeout=60,
        )
        assert restart.returncode == 0, restart.stdout + restart.stderr

        status = subprocess.run(
            [*base, "status", *common],
            text=True,
            capture_output=True,
            timeout=30,
        )
        assert status.returncode == 0
        assert "RUNNING" in status.stdout
    finally:
        subprocess.run(
            [*base, "stop", *common],
            text=True,
            capture_output=True,
            timeout=60,
        )
        subprocess.run(
            [*base, "uninstall", *common, "--remove-data"],
            text=True,
            capture_output=True,
            timeout=60,
        )
    assert not service_exists(service_name)
