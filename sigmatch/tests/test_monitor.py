"""Tests for the injected Monitor loop (no ETW, Sysmon, Windows or Qt)."""

from __future__ import annotations

import threading
from datetime import datetime, timezone
from pathlib import Path

from sigmatch.events import event_from_etw
from sigmatch.monitor import Monitor
from sigmatch.rules import RuleSet, load_rules

TS = datetime(2026, 12, 4, 12, 0, 0, 123456, tzinfo=timezone.utc)

RULE = """title: Monitor Test Rule
id: 11111111-1111-1111-1111-111111111111
status: test
level: high
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\\\cmd.exe'
  condition: selection
"""


def _ruleset(tmp_path: Path) -> RuleSet:
    (tmp_path / "rule.yml").write_text(RULE, encoding="utf-8")
    result = load_rules([tmp_path], use_cache=False)
    assert result.rules, result.errors
    return RuleSet(result.rules)


def _event(image: str = r"C:\Windows\System32\cmd.exe"):
    return event_from_etw(
        1,
        {"Image": image, "CommandLine": image + " /c echo marker"},
        TS,
        computer="TESTHOST",
    )


class FakeSource:
    def __init__(self, events):
        self.events = list(events)
        self.started = False
        self.closed = False
        self.stop_event = None

    def start(self, on_subscribe=None):
        self.started = True
        if on_subscribe is not None:
            on_subscribe()

    def __iter__(self):
        for event in self.events:
            yield event

    def close(self):
        self.closed = True


class FakeSink:
    def __init__(self, fail: bool = False):
        self.calls = []
        self.fail = fail
        self.closed = False

    def emit(self, event, rules):
        if self.fail:
            raise RuntimeError("sink failure")
        self.calls.append((event, list(rules)))
        return len(rules)

    def close(self):
        self.closed = True


class FakeIpc:
    def __init__(self, fail_events: bool = False):
        self.connected = True
        self.hello = []
        self.status = []
        self.progress = []
        self.events = []
        self.fail_events = fail_events
        self.closed = False

    def publish_hello(self, state, **fields):
        self.hello.append((state, fields))

    def publish_status(self, state, **fields):
        self.status.append((state, fields))

    def publish_progress(self, stage, current, total, path=""):
        self.progress.append((stage, current, total, path))

    def publish_event(self, event, rules):
        if self.fail_events:
            raise RuntimeError("ipc failure")
        self.events.append((event, list(rules)))

    def close(self):
        self.closed = True


def test_monitor_ingests_matches_and_publishes(tmp_path):
    ruleset = _ruleset(tmp_path)
    source = FakeSource([_event(), _event("C:\\Windows\\System32\\notepad.exe")])
    sink = FakeSink()
    ipc = FakeIpc()
    monitor = Monitor(source, ruleset, [sink], ipc=ipc, stats_interval=0)

    stats = monitor.run()

    assert source.started and source.closed
    assert stats.events == 2
    assert stats.matches == 1
    assert stats.event_ids[1] == 2
    assert stats.rule_counts["Monitor Test Rule"] == 1
    assert len(sink.calls) == 2
    assert len(sink.calls[0][1]) == 1
    assert len(sink.calls[1][1]) == 0
    assert len(ipc.events) == 2
    assert ipc.status[0][0] == "running"
    assert ipc.status[-1][0] == "stopped"
    assert ipc.status[-1][1]["total_events"] == 2
    assert ipc.status[-1][1]["total_matches"] == 1


def test_monitor_isolates_sink_and_ipc_failures(tmp_path):
    ruleset = _ruleset(tmp_path)
    source = FakeSource([_event()])
    good = FakeSink()
    bad = FakeSink(fail=True)
    ipc = FakeIpc(fail_events=True)
    monitor = Monitor(source, ruleset, [bad, good], ipc=ipc, stats_interval=0)

    stats = monitor.run()

    assert stats.events == 1
    assert stats.matches == 1
    assert len(good.calls) == 1
    assert source.closed


def test_monitor_max_events_stops_the_loop(tmp_path):
    ruleset = _ruleset(tmp_path)
    source = FakeSource([_event(), _event(), _event()])
    stop = threading.Event()
    monitor = Monitor(
        source,
        ruleset,
        [],
        stop_event=stop,
        max_events=2,
        stats_interval=0,
    )

    stats = monitor.run()

    assert stats.events == 2
    assert stop.is_set()


def test_monitor_honours_preset_stop_event(tmp_path):
    ruleset = _ruleset(tmp_path)
    source = FakeSource([_event(), _event()])
    stop = threading.Event()
    stop.set()
    monitor = Monitor(source, ruleset, [], stop_event=stop, stats_interval=0)

    stats = monitor.run()

    assert stats.events == 0
    assert source.closed


def test_monitor_returns_zero_stats_for_empty_source(tmp_path):
    ruleset = _ruleset(tmp_path)
    source = FakeSource([])
    monitor = Monitor(source, ruleset, [], stats_interval=0)
    stats = monitor.run()
    assert stats.events == 0
    assert stats.matches == 0
    assert stats.elapsed >= 0
