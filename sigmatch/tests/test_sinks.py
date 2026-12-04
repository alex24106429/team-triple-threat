"""Tests for the alert sinks and text/JSON formatting (cross-platform)."""

from __future__ import annotations

import io
import json
from datetime import datetime, timezone
from types import SimpleNamespace

from sigmatch.events import event_from_etw
from sigmatch.sinks import (
    CompositeSink,
    EventLogSink,
    JsonlSink,
    JsonTextSink,
    TextSink,
    alert_json,
    format_text,
)

TS = datetime(2026, 12, 4, 12, 0, 0, 123456, tzinfo=timezone.utc)


def _event():
    return event_from_etw(
        1,
        {
            "Image": r"C:\Windows\System32\cmd.exe",
            "CommandLine": r"cmd.exe /c echo sigmatch_sink_marker",
            "User": r"TESTHOST\Administrator",
        },
        TS,
        computer="TESTHOST",
    )


def _rule(level: str = "high", title: str = "Sink Test Rule"):
    return SimpleNamespace(
        level=level,
        title=title,
        id="11111111-1111-1111-1111-111111111111",
        status="test",
        category="process_creation",
        description="test rule",
        tags=("attack.execution",),
        references=("https://example.test/rule",),
        path=r"C:\rules\test.yml",
    )


def test_format_text_and_alert_json_include_rule_metadata():
    event = _event()
    rule = _rule()
    text = format_text(rule, event)
    assert "Sink Test Rule" in text
    assert "event=1" in text
    assert "cmd.exe" in text
    assert f"[rule={rule.id}]" in text

    payload = json.loads(alert_json(rule, event))
    assert payload["event"]["EventID"] == 1
    assert payload["event"]["Computer"] == "TESTHOST"
    assert payload["rule"]["title"] == "Sink Test Rule"
    assert payload["rule"]["category"] == "process_creation"
    assert payload["rule"]["tags"] == ["attack.execution"]


def test_jsonl_sink_appends_one_line_per_match(tmp_path):
    path = tmp_path / "alerts.jsonl"
    sink = JsonlSink(path)
    try:
        assert sink.emit(_event(), [_rule(), _rule(title="Second Rule")]) == 2
    finally:
        sink.close()
    lines = path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    assert json.loads(lines[0])["rule"]["title"] == "Sink Test Rule"
    assert json.loads(lines[1])["rule"]["title"] == "Second Rule"


def test_jsonl_sink_survives_an_unwritable_path(tmp_path):
    sink = JsonlSink(tmp_path / "missing-dir" / "alerts.jsonl")
    # Parent creation normally succeeds; force the internal file handle closed
    # to simulate a disk/permission failure without relying on OS-specific ACLs.
    sink.close()
    assert sink.emit(_event(), [_rule()]) == 0


def test_text_and_json_stream_sinks():
    text_stream = io.StringIO()
    text_sink = TextSink(text_stream)
    assert text_sink.emit(_event(), [_rule()]) == 1
    assert "Sink Test Rule" in text_stream.getvalue()

    json_stream = io.StringIO()
    json_sink = JsonTextSink(json_stream)
    assert json_sink.emit(_event(), [_rule()]) == 1
    assert json.loads(json_stream.getvalue())["rule"]["title"] == "Sink Test Rule"


def test_event_log_sink_maps_levels_and_emits_alert_data():
    class RecordingEventLog(EventLogSink):
        def __init__(self):
            super().__init__("sigmatch-test", enabled=True)
            self.calls = []

        def write(self, text, *, level="info", data=None):
            self.calls.append((text, level, data))
            return True

    sink = RecordingEventLog()
    assert sink.emit(_event(), [_rule("high"), _rule("low", "Low Rule")]) == 2
    assert [call[1] for call in sink.calls] == ["high", "low"]
    payload = json.loads(sink.calls[0][2])
    assert payload["rule"]["title"] == "Sink Test Rule"


def test_composite_sink_isolates_failures():
    calls = []

    class Good:
        def emit(self, event, rules):
            calls.append(("good", len(rules)))
            return len(rules)

        def close(self):
            calls.append(("close-good", 0))

    class Bad:
        def emit(self, event, rules):
            raise RuntimeError("boom")

        def close(self):
            calls.append(("close-bad", 0))

    sink = CompositeSink([Bad(), Good()])
    assert sink.emit(_event(), [_rule()]) == 1
    sink.close()
    assert calls == [("good", 1), ("close-bad", 0), ("close-good", 0)]
