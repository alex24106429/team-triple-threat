"""The single event-processing loop used by the service and foreground runner.

Everything is injected: an :class:`~sigmatch.sources.EventSource`, a compiled
:class:`~sigmatch.rules.RuleSet`, alert sinks and an IPC publisher.  This keeps
the loop testable in milliseconds without Windows, ETW, Sysmon or PyQt6.
"""

from __future__ import annotations

import logging
import threading
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Iterable

from .events import SysmonEvent
from .ipc import IpcPublisher, NullPublisher
from .rules import RuleSet
from .sinks import AlertSink


@dataclass
class MonitorStats:
    events: int = 0
    matches: int = 0
    event_ids: Counter[int] = field(default_factory=Counter)
    rule_counts: Counter[str] = field(default_factory=Counter)
    elapsed: float = 0.0

    @property
    def rate(self) -> float:
        return self.events / self.elapsed if self.elapsed else 0.0

    def to_dict(self) -> dict[str, int | float]:
        return {
            "events": self.events,
            "matches": self.matches,
            "elapsed": self.elapsed,
            "rate": self.rate,
        }


class Monitor:
    """Read events from *source*, match them and fan out to sinks and IPC."""

    def __init__(
        self,
        source: object,
        ruleset: RuleSet,
        sinks: Iterable[AlertSink] = (),
        *,
        ipc: IpcPublisher | None = None,
        stop_event: threading.Event | None = None,
        logger: logging.Logger | None = None,
        max_events: int | None = None,
        stats_interval: float = 60.0,
        on_stats: callable | None = None,
    ) -> None:
        self.source = source
        self.ruleset = ruleset
        self.sinks = list(sinks)
        self.ipc = ipc or NullPublisher()
        self.stop_event = stop_event or threading.Event()
        self.logger = logger or logging.getLogger("sigmatch.monitor")
        self.max_events = max_events
        self.stats_interval = max(0.0, float(stats_interval))
        self.on_stats = on_stats
        self.stats = MonitorStats()

    def stop(self) -> None:
        self.stop_event.set()

    def run(self) -> MonitorStats:
        started = time.monotonic()
        last_stats = started
        self.stats = MonitorStats()
        self.ipc.publish_status(
            "running",
            rules_count=len(self.ruleset),
            total_events=0,
            total_matches=0,
        )
        try:
            start = getattr(self.source, "start", None)
            if start is not None:
                start()
            for event in self.source:  # type: ignore[union-attr]
                if self.stop_event.is_set():
                    break
                self._process(event)
                if self.max_events is not None and self.stats.events >= self.max_events:
                    self.logger.info("Reached max_events=%d; stopping", self.max_events)
                    self.stop_event.set()
                    break
                now = time.monotonic()
                if self.stats_interval and now - last_stats >= self.stats_interval:
                    self._report_stats()
                    last_stats = now
        finally:
            close = getattr(self.source, "close", None)
            if close is not None:
                try:
                    close()
                except Exception:
                    self.logger.exception("cannot close the event source")
            self.stats.elapsed = max(0.0, time.monotonic() - started)
            self._report_stats()
            self.ipc.publish_status(
                "stopped",
                rules_count=len(self.ruleset),
                total_events=self.stats.events,
                total_matches=self.stats.matches,
            )
        return self.stats

    def _process(self, event: SysmonEvent) -> None:
        self.stats.events += 1
        self.stats.event_ids[event.event_id] += 1
        try:
            matched = list(self.ruleset.match(event.event_id, event.lookup))
        except Exception:
            self.logger.exception(
                "failed to evaluate Sysmon event %s", event.event_id
            )
            matched = []

        if matched:
            self.stats.matches += len(matched)
            for rule in matched:
                self.stats.rule_counts[rule.title] += 1

        for sink in self.sinks:
            try:
                sink.emit(event, matched)
            except Exception:
                self.logger.exception(
                    "alert sink %r failed for event %s", sink, event.event_id
                )

        try:
            self.ipc.publish_event(event, matched)
        except Exception:
            # IPC must never affect ETW ingestion or the durable sinks.
            self.logger.exception("cannot publish event over IPC")

    def _report_stats(self) -> None:
        self.logger.info(
            "stats: events=%d matches=%d elapsed=%.1fs rate=%.1f/s",
            self.stats.events,
            self.stats.matches,
            self.stats.elapsed,
            self.stats.rate,
        )
        if self.stats.event_ids:
            self.logger.info(
                "events by id: %s",
                ", ".join(
                    f"{eid}:{count}"
                    for eid, count in self.stats.event_ids.most_common(8)
                ),
            )
        if self.stats.rule_counts:
            self.logger.info(
                "top rules: %s",
                ", ".join(
                    f"{count}x {title}"
                    for title, count in self.stats.rule_counts.most_common(8)
                ),
            )
        if self.on_stats is not None:
            try:
                self.on_stats(self.stats)
            except Exception:
                self.logger.exception("stats callback failed")

