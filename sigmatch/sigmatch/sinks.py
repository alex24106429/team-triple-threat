"""Alert sinks and text/JSON formatting.

The service and the foreground runner share these sinks.  Keeping formatting
here means ``sigmatch run``, the JSONL file and the Windows event log always
contain the same rule/event representation.
"""

from __future__ import annotations

import json
import logging
import sys
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Protocol, TextIO, runtime_checkable

from .events import SysmonEvent
from .rules import Rule

TEXT_FIELDS = (
    "Image",
    "CommandLine",
    "ParentImage",
    "ParentCommandLine",
    "TargetFilename",
    "TargetObject",
    "Details",
    "NewName",
    "DestinationIp",
    "DestinationPort",
    "DestinationHostname",
    "QueryName",
    "PipeName",
    "SourceImage",
    "TargetImage",
    "GrantedAccess",
    "User",
    "State",
)

EVENT_ID_ALERT = 1
EVENT_ID_INFO = 2
EVENT_ID_ERROR = 3


@runtime_checkable
class AlertSink(Protocol):
    """A destination for rule matches."""

    def emit(self, event: SysmonEvent, rules: Sequence[Rule]) -> int: ...

    def close(self) -> None: ...


def _field(event: SysmonEvent, name: str) -> str:
    value = event.get(name)
    return value.strip() if value else ""


def _join(*parts: str) -> str:
    return "  ".join(part for part in parts if part)


def format_text(rule: Rule, event: SysmonEvent) -> str:
    """Format one rule match as the single-line alert used by the CLI."""

    timestamp = (
        event.timestamp.strftime("%Y-%m-%d %H:%M:%S") if event.timestamp else "-"
    )
    parts = [
        f"[{timestamp}]",
        f"{rule.level.upper():<13}",
        f"{rule.title}",
        f"(event={event.event_id}",
    ]
    if event.record_id is not None:
        parts[-1] += f" record={event.record_id}"
    parts[-1] += ")"
    extras: list[str] = []
    for name in TEXT_FIELDS:
        value = event.get(name)
        if value:
            extras.append(f"{name}={value}")
    if extras:
        parts.append(" ".join(extras))
    parts.append(f"[rule={rule.id}]")
    return " ".join(parts)


def alert_json(rule: Rule, event: SysmonEvent) -> str:
    """Format one rule match as a single JSONL alert line."""

    payload = {
        "timestamp": event.timestamp.isoformat() if event.timestamp else None,
        "event": event.to_output(),
        "rule": {
            "title": rule.title,
            "id": rule.id,
            "level": rule.level,
            "status": rule.status,
            "category": rule.category,
            "path": rule.path,
            "tags": list(rule.tags),
        },
    }
    return json.dumps(payload, ensure_ascii=True, separators=(",", ":"))


class TextSink:
    """Write human-readable alerts to a stream (stdout by default)."""

    def __init__(self, stream: TextIO | None = None, *, flush: bool = True) -> None:
        self.stream = stream or sys.stdout
        self.flush = flush

    def emit(self, event: SysmonEvent, rules: Sequence[Rule]) -> int:
        for rule in rules:
            print(format_text(rule, event), file=self.stream, flush=self.flush)
        return len(rules)

    def close(self) -> None:
        try:
            self.stream.flush()
        except Exception:
            pass


class JsonTextSink:
    """Write one JSON alert object per line to a stream (stdout by default)."""

    def __init__(self, stream: TextIO | None = None, *, flush: bool = True) -> None:
        self.stream = stream or sys.stdout
        self.flush = flush

    def emit(self, event: SysmonEvent, rules: Sequence[Rule]) -> int:
        for rule in rules:
            print(alert_json(rule, event), file=self.stream, flush=self.flush)
        return len(rules)

    def close(self) -> None:
        try:
            self.stream.flush()
        except Exception:
            pass


class JsonlSink:
    """Append one JSON object per rule match to a JSONL file."""

    def __init__(
        self,
        path: str | Path,
        *,
        logger: logging.Logger | None = None,
        buffering: int = 1,
    ) -> None:
        self.path = Path(path)
        self.logger = logger or logging.getLogger("sigmatch.sinks")
        self._file: TextIO | None = None
        self._buffering = buffering
        self.failures = 0
        self._open()

    def _open(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._file = self.path.open(
                "a", encoding="utf-8", buffering=self._buffering
            )
        except OSError as exc:
            self.logger.error("cannot open alert file %s: %s", self.path, exc)
            self._file = None

    def emit(self, event: SysmonEvent, rules: Sequence[Rule]) -> int:
        if self._file is None:
            return 0
        try:
            for rule in rules:
                self._file.write(alert_json(rule, event) + "\n")
            self._file.flush()
        except OSError as exc:
            self.failures += 1
            self.logger.error("cannot write alert file %s: %s", self.path, exc)
            try:
                self._file.close()
            except Exception:
                pass
            self._file = None
            return 0
        return len(rules)

    def close(self) -> None:
        if self._file is not None:
            try:
                self._file.close()
            except Exception:
                pass
            self._file = None


class EventLogSink:
    """Write alerts and lifecycle messages to the Windows Application log."""

    def __init__(
        self,
        source: str,
        *,
        enabled: bool = True,
        logger: logging.Logger | None = None,
    ) -> None:
        self.source = source or "sigmatch"
        self.enabled = bool(enabled)
        self.logger = logger or logging.getLogger("sigmatch.sinks")
        self._last_failure_log = 0.0

    def ensure_registered(self) -> bool:
        if not self.enabled:
            return False
        if sys.platform != "win32":
            return False
        try:
            import win32evtlog  # noqa: F401
            import win32evtlogutil
        except ImportError:
            self.logger.warning(
                "pywin32 is not available; Windows event log alerts are disabled"
            )
            self.enabled = False
            return False
        try:
            win32evtlogutil.AddSourceToRegistry(self.source, win32evtlog.__file__)
            return True
        except Exception as exc:
            self.logger.warning(
                "cannot register event log source %r: %s", self.source, exc
            )
            return False

    def write(
        self,
        text: str,
        *,
        level: str = "info",
        data: bytes | str | None = None,
    ) -> bool:
        if not self.enabled or sys.platform != "win32":
            return False
        try:
            import win32evtlog
            import win32evtlogutil
        except ImportError:
            return False

        level_name = (level or "info").casefold()
        if level_name in {"critical", "high", "error"}:
            event_type = win32evtlog.EVENTLOG_ERROR_TYPE
            event_id = EVENT_ID_ERROR if level_name == "error" else EVENT_ID_ALERT
        elif level_name in {"medium", "warning", "warn"}:
            event_type = win32evtlog.EVENTLOG_WARNING_TYPE
            event_id = EVENT_ID_ALERT
        else:
            event_type = win32evtlog.EVENTLOG_INFORMATION_TYPE
            event_id = EVENT_ID_INFO

        if len(text) > 30_000:
            text = text[:29_997] + "..."
        if isinstance(data, str):
            data = data.encode("utf-8", errors="replace")
        if data is not None and len(data) > 30_000:
            data = data[:30_000]
        try:
            win32evtlogutil.ReportEvent(
                self.source,
                event_id,
                eventType=event_type,
                strings=[text],
                data=data,
            )
            return True
        except Exception as exc:
            import time

            now = time.monotonic()
            if now - self._last_failure_log >= 60:
                self._last_failure_log = now
                self.logger.warning(
                    "cannot write to Windows event log source %r: %s",
                    self.source,
                    exc,
                )
            return False

    def emit(self, event: SysmonEvent, rules: Sequence[Rule]) -> int:
        for rule in rules:
            self.write(
                format_text(rule, event),
                level=rule.level,
                data=alert_json(rule, event),
            )
        return len(rules)

    def close(self) -> None:
        pass


class CompositeSink:
    """Fan out one event to several sinks, isolating per-sink failures."""

    def __init__(
        self,
        sinks: Iterable[AlertSink],
        *,
        logger: logging.Logger | None = None,
    ) -> None:
        self.sinks = list(sinks)
        self.logger = logger or logging.getLogger("sigmatch.sinks")

    def emit(self, event: SysmonEvent, rules: Sequence[Rule]) -> int:
        written = 0
        for sink in self.sinks:
            try:
                written = max(written, sink.emit(event, rules))
            except Exception:
                self.logger.exception("alert sink %r failed", sink)
        return written

    def close(self) -> None:
        for sink in self.sinks:
            try:
                sink.close()
            except Exception:
                self.logger.exception("cannot close alert sink %r", sink)


def event_log_source_name(service_name: str = "sigmatch") -> str:
    return service_name or "sigmatch"


__all__ = [
    "AlertSink",
    "CompositeSink",
    "EVENT_ID_ALERT",
    "EVENT_ID_ERROR",
    "EVENT_ID_INFO",
    "EventLogSink",
    "JsonlSink",
    "JsonTextSink",
    "TextSink",
    "TEXT_FIELDS",
    "alert_json",
    "format_text",
]
