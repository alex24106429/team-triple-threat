"""IPC DTOs and the bounded alert feed used by Kestrel GUI."""

from __future__ import annotations

import itertools
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from collections.abc import Iterable
from typing import Any, Mapping

from PyQt6.QtCore import QAbstractListModel, QModelIndex, QObject, Qt, pyqtSignal

from .render import event_summary

LEVELS = {
    "informational": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

ALERT_LEVELS = frozenset({"high", "critical"})
MAX_ALERTS = 100

_ALERT_IDS = itertools.count(1)
_ALERT_IDS_LOCK = threading.Lock()


def _next_alert_id() -> str:
    with _ALERT_IDS_LOCK:
        return f"alert-{next(_ALERT_IDS)}"


@dataclass(frozen=True)
class Problem:
    """A user-facing error or warning."""

    title: str
    message: str
    details: str = ""

    @classmethod
    def from_payload(cls, payload: Mapping[str, Any]) -> "Problem":
        return cls(
            str(payload.get("title") or "sigmatch problem"),
            str(payload.get("message") or ""),
            str(payload.get("details") or ""),
        )


@dataclass(frozen=True)
class IpcRule:
    title: str
    id: str
    level: str
    status: str = ""
    category: str = "generic"
    description: str = ""
    tags: tuple[str, ...] = ()
    references: tuple[str, ...] = ()
    path: str = ""

    @classmethod
    def from_payload(cls, payload: Mapping[str, Any]) -> "IpcRule":
        return cls(
            title=str(payload.get("title") or ""),
            id=str(payload.get("id") or ""),
            level=str(payload.get("level") or "informational").lower(),
            status=str(payload.get("status") or ""),
            category=str(payload.get("category") or "generic"),
            description=str(payload.get("description") or ""),
            tags=tuple(str(tag) for tag in (payload.get("tags") or ())),
            references=tuple(str(ref) for ref in (payload.get("references") or ())),
            path=str(payload.get("path") or ""),
        )

    @property
    def is_relevant(self) -> bool:
        return self.level.casefold() in ALERT_LEVELS


def _parse_timestamp(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        stamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return stamp


@dataclass
class IpcEvent:
    event_id: int
    data: dict[str, str] = field(default_factory=dict)
    record_id: int | None = None
    timestamp: datetime | None = None
    channel: str = "Microsoft-Windows-Sysmon/Operational"
    provider: str = "Microsoft-Windows-Sysmon"
    computer: str = ""
    lookup: dict[str, str] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self.lookup = {key.lower(): value for key, value in self.data.items()}

    @classmethod
    def from_payload(cls, payload: Mapping[str, Any]) -> "IpcEvent":
        data = payload.get("Data") or payload.get("data") or {}
        if not isinstance(data, Mapping):
            data = {}
        record_id = payload.get("EventRecordID", payload.get("record_id"))
        try:
            record_id = int(record_id) if record_id is not None else None
        except (TypeError, ValueError):
            record_id = None
        try:
            event_id = int(payload.get("EventID", payload.get("event_id", 0)) or 0)
        except (TypeError, ValueError):
            event_id = 0
        return cls(
            event_id=event_id,
            data={str(key): str(value) for key, value in data.items()},
            record_id=record_id,
            timestamp=_parse_timestamp(
                payload.get("UtcTime", payload.get("timestamp"))
            ),
            channel=str(
                payload.get("Channel")
                or payload.get("channel")
                or "Microsoft-Windows-Sysmon/Operational"
            ),
            provider=str(
                payload.get("Provider")
                or payload.get("provider")
                or "Microsoft-Windows-Sysmon"
            ),
            computer=str(payload.get("Computer") or payload.get("computer") or ""),
        )

    def get(self, name: str) -> str | None:
        return self.lookup.get(name.lower())

    def has(self, name: str) -> bool:
        return name.lower() in self.lookup


def rules_by_severity(rules: Iterable[IpcRule]) -> tuple[IpcRule, ...]:
    """Return rules critical-first, then alphabetically by title."""

    return tuple(
        sorted(
            rules,
            key=lambda rule: (
                -LEVELS.get(rule.level.casefold(), 0),
                rule.title.casefold(),
            ),
        )
    )


def relevant_rules(rules: Iterable[IpcRule]) -> tuple[IpcRule, ...]:
    return tuple(rule for rule in rules if rule.is_relevant)


@dataclass
class AlertItem:
    """One Sysmon event with all high/critical rules that matched it."""

    id: str
    severity: str
    rules: tuple[IpcRule, ...]
    event: IpcEvent
    summary: str
    acknowledged: bool = False
    received_at: datetime = field(
        default_factory=lambda: datetime.now(timezone.utc)
    )

    @property
    def primary_rule(self) -> IpcRule | None:
        return self.rules[0] if self.rules else None

    @property
    def title(self) -> str:
        rule = self.primary_rule
        return rule.title if rule is not None else "Kestrel alert"

    @property
    def rule_count(self) -> int:
        return len(self.rules)

    @property
    def is_critical(self) -> bool:
        return self.severity.casefold() == "critical"

    @property
    def timestamp(self) -> datetime:
        return self.event.timestamp or self.received_at

    @classmethod
    def from_payload(
        cls,
        event_payload: Mapping[str, Any] | IpcEvent,
        rules_payload: Iterable[Mapping[str, Any] | IpcRule],
    ) -> "AlertItem | None":
        """Build an alert, or return ``None`` for an irrelevant event.

        Filtering happens *before* the event is parsed so informational/low/
        medium events never allocate UI objects or enter the feed.
        """

        parsed_rules_list: list[IpcRule] = []
        for item in rules_payload or ():
            if isinstance(item, IpcRule):
                parsed_rules_list.append(item)
            elif isinstance(item, Mapping):
                parsed_rules_list.append(IpcRule.from_payload(item))
        parsed_rules = tuple(parsed_rules_list)
        relevant = relevant_rules(parsed_rules)
        if not relevant:
            return None

        ordered = rules_by_severity(relevant)
        severity = (
            "critical"
            if any(rule.level.casefold() == "critical" for rule in ordered)
            else "high"
        )
        event = (
            event_payload
            if isinstance(event_payload, IpcEvent)
            else IpcEvent.from_payload(event_payload)
        )
        return cls(
            id=_next_alert_id(),
            severity=severity,
            rules=ordered,
            event=event,
            summary=event_summary(event),
        )

    @classmethod
    def from_message(cls, payload: Mapping[str, Any]) -> "AlertItem | None":
        event_payload = payload.get("event")
        if not isinstance(event_payload, (Mapping, IpcEvent)):
            return None
        rules = payload.get("rules") or ()
        if not isinstance(rules, Iterable) or isinstance(rules, (str, bytes, Mapping)):
            return None
        return cls.from_payload(event_payload, rules)


class AlertFeedModel(QAbstractListModel):
    """Newest-first, bounded list of high/critical alerts.

    The model owns the unread count used by the tray badge.  Opening/focusing
    the window calls :meth:`mark_all_read`; new alerts start unread.
    """

    alert_added = pyqtSignal(object)
    alerts_changed = pyqtSignal()
    unread_changed = pyqtSignal(int)

    def __init__(
        self,
        parent: QObject | None = None,
        *,
        max_alerts: int = MAX_ALERTS,
    ) -> None:
        super().__init__(parent)
        self._alerts: list[AlertItem] = []
        self._max_alerts = max(1, int(max_alerts))

    # -- QAbstractListModel -------------------------------------------------

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return len(self._alerts)

    def data(self, index: QModelIndex, role: int = 0):
        if not index.isValid() or not (0 <= index.row() < len(self._alerts)):
            return None
        alert = self._alerts[index.row()]
        if role in (Qt.ItemDataRole.DisplayRole, Qt.ItemDataRole.ToolTipRole):
            return f"{alert.title}\n{alert.summary}"
        if role == Qt.ItemDataRole.UserRole:
            return alert
        return None

    # -- feed operations -----------------------------------------------------

    @property
    def alerts(self) -> list[AlertItem]:
        return list(self._alerts)

    @property
    def max_alerts(self) -> int:
        return self._max_alerts

    @property
    def unread_count(self) -> int:
        return sum(1 for alert in self._alerts if not alert.acknowledged)

    @property
    def count(self) -> int:
        return len(self._alerts)

    @property
    def alert_count(self) -> int:
        return len(self._alerts)

    @property
    def unread(self) -> int:
        return self.unread_count

    def __len__(self) -> int:
        return len(self._alerts)

    def alert_at(self, row: int) -> AlertItem | None:
        if 0 <= row < len(self._alerts):
            return self._alerts[row]
        return None

    row_at = alert_at

    def add_alert(self, alert: AlertItem | None) -> AlertItem | None:
        if alert is None:
            return None
        if len(self._alerts) >= self._max_alerts:
            self.beginRemoveRows(
                QModelIndex(), self._max_alerts - 1, self._max_alerts - 1
            )
            self._alerts.pop()
            self.endRemoveRows()
        self.beginInsertRows(QModelIndex(), 0, 0)
        self._alerts.insert(0, alert)
        self.endInsertRows()
        self.alert_added.emit(alert)
        self.alerts_changed.emit()
        self.unread_changed.emit(self.unread_count)
        return alert

    def add_event_message(
        self,
        payload: Mapping[str, Any],
        rules: Iterable[Mapping[str, Any]] | None = None,
    ) -> AlertItem | None:
        """Add an IPC event message (or an event/rules pair)."""

        if rules is not None:
            return self.add_from_event(payload, rules)
        alert = AlertItem.from_message(payload)
        if alert is None:
            return None
        return self.add_alert(alert)

    add = add_alert
    push = add_alert
    add_message = add_event_message
    add_event_payload = add_event_message
    ingest_event = add_event_message
    ingest = add_event_message

    def add_from_event(
        self,
        event_payload: Mapping[str, Any],
        rules_payload: Iterable[Mapping[str, Any]],
    ) -> AlertItem | None:
        alert = AlertItem.from_payload(event_payload, rules_payload)
        if alert is None:
            return None
        return self.add_alert(alert)

    def dismiss(self, alert_or_id: AlertItem | str) -> bool:
        target_id = (
            alert_or_id.id
            if isinstance(alert_or_id, AlertItem)
            else str(alert_or_id)
        )
        for row, alert in enumerate(self._alerts):
            if alert.id == target_id:
                self.beginRemoveRows(QModelIndex(), row, row)
                del self._alerts[row]
                self.endRemoveRows()
                self.alerts_changed.emit()
                self.unread_changed.emit(self.unread_count)
                return True
        return False

    remove = dismiss
    remove_alert = dismiss

    def mark_all_read(self) -> int:
        changed = 0
        for row, alert in enumerate(self._alerts):
            if not alert.acknowledged:
                alert.acknowledged = True
                changed += 1
                index = self.index(row, 0)
                self.dataChanged.emit(index, index, [])
        if changed:
            self.unread_changed.emit(0)
            self.alerts_changed.emit()
        return changed

    acknowledge_all = mark_all_read
    mark_read = mark_all_read

    def clear(self) -> None:
        if not self._alerts:
            return
        self.beginResetModel()
        self._alerts.clear()
        self.endResetModel()
        self.alerts_changed.emit()
        self.unread_changed.emit(0)

    clear_alerts = clear


@dataclass
class ServiceState:
    """Connection + service state shown by the status card and tray."""

    connection: str = "disconnected"  # disconnected | connecting | connected
    state: str = "disconnected"
    rules_count: int = 0
    files_scanned: int = 0
    total_events: int = 0
    total_matches: int = 0
    progress_stage: str = ""
    progress_current: int = 0
    progress_total: int = 0
    progress_path: str = ""
    warning: Problem | None = None
    error: Problem | None = None
    reason: str = ""
    reason_details: str = ""
    updated_at: datetime = field(
        default_factory=lambda: datetime.now(timezone.utc)
    )

    @property
    def is_connected(self) -> bool:
        return self.connection == "connected"

    @property
    def is_running(self) -> bool:
        return self.connection == "connected" and self.state == "running"

    @property
    def has_warning(self) -> bool:
        return self.warning is not None

    @property
    def has_error(self) -> bool:
        return self.error is not None

    @property
    def display_state(self) -> str:
        """Map the wire state to one of the status-card visual states."""

        if self.connection == "disconnected":
            return "disconnected"
        if self.connection == "connecting":
            return "connecting"
        if self.state in {"discovering", "loading"}:
            return "loading"
        if self.state == "running":
            return "running_warning" if self.warning is not None else "running"
        if self.state == "stopped":
            return "stopped"
        if self.state == "error":
            return "error"
        return "connecting"

    def _touch(self) -> None:
        self.updated_at = datetime.now(timezone.utc)

    def connecting(self) -> "ServiceState":
        self.connection = "connecting"
        self.state = "connecting"
        self.error = None
        self.reason = ""
        self.reason_details = ""
        self._touch()
        return self

    def connected(self) -> "ServiceState":
        self.connection = "connected"
        if self.state in {"", "disconnected", "connecting"}:
            self.state = "connecting"
        self.reason = ""
        self.reason_details = ""
        self._touch()
        return self

    def disconnected(self, reason: str = "", details: str = "") -> "ServiceState":
        self.connection = "disconnected"
        self.state = "disconnected"
        self.warning = None
        self.error = None
        if reason:
            self.reason = reason
        elif not self.reason:
            self.reason = "The sigmatch service isn't reachable."
        if details:
            self.reason_details = details
        self._touch()
        return self

    def apply_hello(self, payload: Mapping[str, Any]) -> "ServiceState":
        self.connection = "connected"
        state = str(payload.get("state") or "running").casefold()
        if state == "discovering":
            state = "discovering"
        self.state = state or "running"
        self._update_counts(payload)
        self.warning = _problem_from(payload.get("warning"))
        self.error = _problem_from(payload.get("error"))
        if state not in {"running", "error", "stopped"}:
            self.error = None
        if state == "running":
            self.error = None
        self.reason = ""
        self.reason_details = ""
        self._touch()
        return self

    def apply_progress(self, payload: Mapping[str, Any]) -> "ServiceState":
        stage = str(payload.get("stage") or "loading").casefold()
        self.connection = "connected"
        self.state = "discovering" if stage == "discovering" else "loading"
        self.progress_stage = stage
        self.progress_current = _int(payload.get("current"))
        self.progress_total = _int(payload.get("total"))
        self.progress_path = str(payload.get("path") or "")
        self.error = None
        self.warning = None
        self._touch()
        return self

    def apply_message(self, payload: Mapping[str, Any]) -> "ServiceState":
        """Apply one IPC hello/progress/status message by its ``type``."""

        kind = str(payload.get("type") or "").casefold()
        if kind == "hello":
            return self.apply_hello(payload)
        if kind == "progress":
            return self.apply_progress(payload)
        if kind == "status":
            return self.apply_status(payload)
        return self

    def apply_status(self, payload: Mapping[str, Any]) -> "ServiceState":
        self.connection = "connected"
        state = str(payload.get("state") or self.state).casefold()
        if state:
            self.state = state
        self._update_counts(payload)
        if "warning" in payload:
            self.warning = _problem_from(payload.get("warning"))
        if "error" in payload:
            self.error = _problem_from(payload.get("error"))
        if state == "running":
            self.error = None
        self._touch()
        return self

    def _update_counts(self, payload: Mapping[str, Any]) -> None:
        if "rules_count" in payload and payload["rules_count"] is not None:
            self.rules_count = _int(payload["rules_count"])
        if "files_scanned" in payload and payload["files_scanned"] is not None:
            self.files_scanned = _int(payload["files_scanned"])
        if "total_events" in payload and payload["total_events"] is not None:
            self.total_events = _int(payload["total_events"])
        if "total_matches" in payload and payload["total_matches"] is not None:
            self.total_matches = _int(payload["total_matches"])


def _int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _problem_from(value: Any) -> Problem | None:
    if isinstance(value, Mapping):
        return Problem.from_payload(value)
    if isinstance(value, Problem):
        return value
    return None


__all__ = [
    "ALERT_LEVELS",
    "AlertFeedModel",
    "AlertItem",
    "IpcEvent",
    "IpcRule",
    "LEVELS",
    "MAX_ALERTS",
    "Problem",
    "ServiceState",
    "relevant_rules",
    "rules_by_severity",
]
