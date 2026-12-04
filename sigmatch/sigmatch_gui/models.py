"""IPC DTOs and Qt table models for the sigmatch desktop UI."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping

from PyQt6.QtCore import (
    QAbstractTableModel,
    QModelIndex,
    QObject,
    QSortFilterProxyModel,
    Qt,
)
from PyQt6.QtGui import QColor, QFont
from PyQt6.QtWidgets import QApplication

LEVELS = {
    "informational": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

LEVEL_BACKGROUND = {
    "critical": QColor("#c50f1f"),
    "high": QColor("#d83b01"),
    "medium": QColor("#f2c811"),
    "low": QColor("#0f6cbd"),
}
LEVEL_FOREGROUND = {
    "critical": QColor("#ffffff"),
    "high": QColor("#ffffff"),
    "medium": QColor("#1b1b1b"),
    "low": QColor("#ffffff"),
}
LEVEL_HTML_COLOR = {
    "critical": "#c50f1f",
    "high": "#d83b01",
    "medium": "#8a6d00",
    "low": "#0f6cbd",
    "informational": "#6b6b6b",
}

# Rolling window of events that matched no rule.  Matched events are kept
# separately because they are the reason the window is open in the first place.
MAX_ROWS = 10_000
# Safety valve on matched events so a long run cannot grow without bound.
MAX_MATCHED_ROWS = 50_000
BATCH_INTERVAL_MS = 80
MAX_PENDING_EVENTS = 10_000


@dataclass(frozen=True)
class Problem:
    """A user-facing error or warning."""

    title: str
    message: str
    details: str = ""

    @classmethod
    def from_payload(cls, payload: Mapping[str, Any]) -> Problem:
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
    status: str
    category: str
    description: str
    tags: tuple[str, ...] = ()
    references: tuple[str, ...] = ()
    path: str = ""

    @classmethod
    def from_payload(cls, payload: Mapping[str, Any]) -> IpcRule:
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
    def from_payload(cls, payload: Mapping[str, Any]) -> IpcEvent:
        data = payload.get("Data") or payload.get("data") or {}
        if not isinstance(data, Mapping):
            data = {}
        record_id = payload.get("EventRecordID", payload.get("record_id"))
        try:
            record_id = int(record_id) if record_id is not None else None
        except (TypeError, ValueError):
            record_id = None
        return cls(
            event_id=int(payload.get("EventID", payload.get("event_id", 0)) or 0),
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


@dataclass(frozen=True)
class LiveEventRow:
    event: IpcEvent
    rules: tuple[IpcRule, ...]
    summary: str

    @property
    def match_count(self) -> int:
        return len(self.rules)

    @property
    def max_level(self) -> str | None:
        if not self.rules:
            return None
        return max(
            (rule.level.lower() for rule in self.rules),
            key=lambda level: LEVELS.get(level, 0),
        )


def _local_timestamp(event: IpcEvent) -> str:
    timestamp = event.timestamp
    if timestamp is None:
        return ""
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    return timestamp.astimezone().strftime("%Y-%m-%d %H:%M:%S")


def _format_count(value: int) -> str:
    return f"{value:,}"


def _overflow_indices(
    rows: list[LiveEventRow], max_rows: int, max_matched_rows: int
) -> set[int]:
    """Return the indices of rows to drop, oldest unmatched rows first."""
    unmatched = [index for index, row in enumerate(rows) if not row.match_count]
    matched = [index for index, row in enumerate(rows) if row.match_count]
    drop = set(unmatched[: max(0, len(unmatched) - max_rows)])
    drop.update(matched[: max(0, len(matched) - max_matched_rows)])
    return drop


def _removal_ranges(indices: list[int]) -> list[tuple[int, int]]:
    """Group sorted row indices into inclusive ``(start, end)`` runs."""
    ranges: list[tuple[int, int]] = []
    for index in indices:
        if ranges and index == ranges[-1][1] + 1:
            ranges[-1] = (ranges[-1][0], index)
        else:
            ranges.append((index, index))
    ranges.reverse()
    return ranges


def rules_by_severity(rules: Iterable[IpcRule]) -> list[IpcRule]:
    return sorted(
        rules,
        key=lambda rule: (-LEVELS.get(rule.level.lower(), 0), rule.title.casefold()),
    )


class EventTableModel(QAbstractTableModel):
    HEADERS = ("Time", "Event", "Summary", "Matches", "Level", "Record")

    def __init__(
        self,
        parent: QObject | None = None,
        *,
        max_rows: int = MAX_ROWS,
        max_matched_rows: int = MAX_MATCHED_ROWS,
    ) -> None:
        super().__init__(parent)
        self._rows: list[LiveEventRow] = []
        self._max_rows = max(1, max_rows)
        self._max_matched_rows = max(1, max_matched_rows)
        self._bold_font = QFont(QApplication.font())
        self._bold_font.setBold(True)

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return len(self._rows)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return len(self.HEADERS)

    def headerData(
        self, section: int, orientation: Qt.Orientation, role: int = 0
    ):
        if (
            role == Qt.ItemDataRole.DisplayRole
            and orientation == Qt.Orientation.Horizontal
        ):
            return self.HEADERS[section]
        return None

    def data(self, index: QModelIndex, role: int = 0):
        if not index.isValid() or not (0 <= index.row() < len(self._rows)):
            return None
        row = self._rows[index.row()]
        column = index.column()
        event = row.event

        if role == Qt.ItemDataRole.DisplayRole:
            if column == 0:
                return _local_timestamp(event)
            if column == 1:
                from .render import event_type_name

                return f"{event.event_id}  {event_type_name(event.event_id)}"
            if column == 2:
                return " ".join(row.summary.splitlines())
            if column == 3:
                return str(row.match_count) if row.match_count else "-"
            if column == 4:
                level = row.max_level
                return level.title() if level else ""
            if column == 5:
                return str(event.record_id) if event.record_id is not None else "-"
            return None

        if role == Qt.ItemDataRole.ToolTipRole:
            from .render import event_type_name

            tooltip = [
                f"{_local_timestamp(event) or '(no timestamp)'}",
                f"Event {event.event_id}: {event_type_name(event.event_id)}",
                row.summary,
            ]
            if event.record_id is not None:
                tooltip.append(f"Record ID: {event.record_id}")
            tooltip.append("")
            if row.rules:
                tooltip.append(f"Matched {len(row.rules)} rule(s):")
                tooltip.extend(
                    f"  [{rule.level.upper()}] {rule.title}"
                    for rule in rules_by_severity(row.rules)[:12]
                )
                if len(row.rules) > 12:
                    tooltip.append(f"  ... and {len(row.rules) - 12} more")
            else:
                tooltip.append("No Sigma rule matched this event.")
            return "\n".join(tooltip)

        if role == Qt.ItemDataRole.UserRole:
            return row

        if role == Qt.ItemDataRole.TextAlignmentRole and column in {3, 5}:
            return int(
                Qt.AlignmentFlag.AlignCenter | Qt.AlignmentFlag.AlignVCenter
            )

        if role == Qt.ItemDataRole.FontRole:
            if column == 3 and row.rules:
                return self._bold_font
            if column == 4 and row.max_level in LEVEL_BACKGROUND:
                return self._bold_font
            return None

        if role == Qt.ItemDataRole.ForegroundRole and column == 4:
            return LEVEL_FOREGROUND.get(row.max_level or "")

        if role == Qt.ItemDataRole.BackgroundRole and column == 4:
            return LEVEL_BACKGROUND.get(row.max_level or "")

        return None

    def append_rows(self, rows: Iterable[LiveEventRow]) -> None:
        incoming = list(rows)
        if not incoming:
            return
        start = len(self._rows)
        self.beginInsertRows(QModelIndex(), start, start + len(incoming) - 1)
        self._rows.extend(incoming)
        self.endInsertRows()
        self._trim()

    def _trim(self) -> None:
        drop = _overflow_indices(self._rows, self._max_rows, self._max_matched_rows)
        if not drop:
            return
        for start, end in _removal_ranges(sorted(drop)):
            self.beginRemoveRows(QModelIndex(), start, end)
            del self._rows[start : end + 1]
            self.endRemoveRows()

    def row_at(self, row: int) -> LiveEventRow | None:
        if 0 <= row < len(self._rows):
            return self._rows[row]
        return None

    def clear(self) -> None:
        if not self._rows:
            return
        self.beginResetModel()
        self._rows.clear()
        self.endResetModel()

    @property
    def max_rows(self) -> int:
        return self._max_rows

    @property
    def max_matched_rows(self) -> int:
        return self._max_matched_rows


class EventFilterProxyModel(QSortFilterProxyModel):
    """Hide events that did not match any Sigma rule, without touching the source."""

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._matched_only = False
        self.setDynamicSortFilter(True)

    @property
    def matched_only(self) -> bool:
        return self._matched_only

    def set_matched_only(self, enabled: bool) -> None:
        enabled = bool(enabled)
        if enabled == self._matched_only:
            return
        self._matched_only = enabled
        self.invalidateFilter()

    def filterAcceptsRow(
        self, source_row: int, _source_parent: QModelIndex
    ) -> bool:
        if not self._matched_only:
            return True
        model = self.sourceModel()
        if not isinstance(model, EventTableModel):
            return True
        row = model.row_at(source_row)
        return bool(row is not None and row.match_count)


__all__ = [
    "BATCH_INTERVAL_MS",
    "EventFilterProxyModel",
    "EventTableModel",
    "IpcEvent",
    "IpcRule",
    "LEVELS",
    "LEVEL_BACKGROUND",
    "LEVEL_FOREGROUND",
    "LEVEL_HTML_COLOR",
    "LiveEventRow",
    "MAX_MATCHED_ROWS",
    "MAX_PENDING_EVENTS",
    "MAX_ROWS",
    "Problem",
    "_format_count",
    "_local_timestamp",
    "_overflow_indices",
    "_removal_ranges",
    "rules_by_severity",
]
