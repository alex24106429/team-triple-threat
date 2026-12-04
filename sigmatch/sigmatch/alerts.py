"""Alert formatting and notification helpers shared by the CLI, GUI and service.

Keeping the text/JSON representation here means the headless Windows service
emits exactly the same alerts as ``sigmatch live`` and the desktop UI.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Iterable, Sequence

from .events import SysmonEvent
from .rules import LEVELS, Rule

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

EVENT_NAMES = {
    1: "Process Create",
    2: "File Creation Time Changed",
    3: "Network Connection",
    4: "Sysmon Service State Changed",
    5: "Process Terminated",
    6: "Driver Loaded",
    7: "Image Loaded",
    8: "CreateRemoteThread",
    9: "RawAccessRead",
    10: "Process Access",
    11: "File Create",
    12: "Registry Object Added or Deleted",
    13: "Registry Value Set",
    14: "Registry Key or Value Renamed",
    15: "FileCreateStreamHash",
    16: "Sysmon Config Change",
    17: "Pipe Created",
    18: "Pipe Connected",
    19: "WMI Event Filter",
    20: "WMI Event Consumer",
    21: "WMI Consumer Filter",
    22: "DNS Query",
    23: "File Delete (Archived)",
    24: "Clipboard Change",
    25: "Process Tampering",
    26: "File Delete Detected",
    27: "File Block Executable",
    28: "File Block Shredding",
    29: "File Executable Detected",
    255: "Sysmon Error",
}


def event_type_name(event_id: int) -> str:
    return EVENT_NAMES.get(event_id, f"Event {event_id}")


def _field(event: SysmonEvent, name: str) -> str:
    value = event.get(name)
    return value.strip() if value else ""


def _join(*parts: str) -> str:
    return "  ".join(part for part in parts if part)


def event_summary(event: SysmonEvent) -> str:
    """Return a compact, human-readable summary of a Sysmon event."""

    eid = event.event_id
    image = _field(event, "Image")
    target = _field(event, "TargetFilename")
    target_object = _field(event, "TargetObject")

    if eid == 1:
        summary = _join(image, _field(event, "CommandLine"))
    elif eid == 2:
        summary = target
    elif eid == 3:
        destination = _field(event, "DestinationHostname") or _field(
            event, "DestinationIp"
        )
        port = _field(event, "DestinationPort")
        if destination and port:
            destination = f"{destination}:{port}"
        if destination:
            summary = _join(image, "->", destination) if image else destination
        else:
            summary = image
    elif eid == 4:
        summary = _field(event, "State") or "Sysmon service state changed"
    elif eid == 5:
        summary = image
    elif eid == 6:
        summary = _join(_field(event, "ImageLoaded"), "driver loaded")
    elif eid == 7:
        summary = _field(event, "ImageLoaded")
    elif eid == 8:
        source = _field(event, "SourceImage")
        target_image = _field(event, "TargetImage")
        summary = " -> ".join(part for part in (source, target_image) if part)
    elif eid == 9:
        summary = _join(image, _field(event, "Device"))
    elif eid == 10:
        source = _field(event, "SourceImage")
        target_image = _field(event, "TargetImage")
        access = _field(event, "GrantedAccess")
        summary = " -> ".join(part for part in (source, target_image) if part)
        if access:
            summary = _join(summary, f"access={access}")
    elif eid in {12, 13, 14}:
        summary = _join(
            target_object, _field(event, "Details"), _field(event, "NewName")
        )
    elif eid == 15:
        summary = target
    elif eid == 16:
        summary = "Sysmon configuration changed"
    elif eid in {17, 18}:
        summary = _join(_field(event, "PipeName"), image)
    elif eid in {19, 20, 21}:
        summary = _join(
            _field(event, "EventType"),
            _field(event, "Operation"),
            _field(event, "Query"),
            _field(event, "Consumer"),
            _field(event, "Destination"),
        )
    elif eid == 22:
        summary = _join(_field(event, "QueryName"), _field(event, "QueryResults"))
    elif eid in {23, 26, 27, 28}:
        summary = target
    elif eid == 24:
        summary = _join(image, _field(event, "ClientInfo"))
    elif eid == 25:
        summary = _join(image, _field(event, "Type"))
    elif eid == 29:
        summary = _field(event, "Image") or target
    else:
        summary = _join(
            image,
            target,
            target_object,
            _field(event, "QueryName"),
            _field(event, "PipeName"),
            _field(event, "DestinationIp"),
        )

    if not summary:
        summary = _join(
            image,
            target,
            target_object,
            _field(event, "CommandLine"),
            _field(event, "Details"),
        )
    return summary or "(no event data)"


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
            "path": rule.path,
            "tags": list(rule.tags),
        },
    }
    return json.dumps(payload, ensure_ascii=True, separators=(",", ":"))


def rules_by_severity(rules: Iterable[Rule]) -> list[Rule]:
    return sorted(
        rules,
        key=lambda rule: (-LEVELS.get(rule.level.lower(), 0), rule.title.casefold()),
    )


def severity_rank(level: str | None) -> int:
    return LEVELS.get((level or "").lower(), -1)


def _notification_threshold(min_level: str) -> int:
    level = min_level.strip().lower()
    if level in {"", "off", "none", "disabled"}:
        return 10_000
    return LEVELS.get(level, LEVELS["high"])


@dataclass(frozen=True)
class Notification:
    title: str
    message: str
    critical: bool


def notification_payload(
    rules: Sequence[Rule],
    event: SysmonEvent,
    min_level: str = "high",
) -> Notification | None:
    """Build one aggregated desktop notification for an event's matches."""

    threshold = _notification_threshold(min_level)
    relevant = [
        rule
        for rule in rules
        if LEVELS.get(rule.level.lower(), 0) >= threshold
    ]
    if not relevant:
        return None

    relevant = rules_by_severity(relevant)
    top_level = relevant[0].level.lower()
    critical = top_level == "critical"
    if critical:
        title = "sigmatch - Critical Sigma match"
    elif top_level == "high":
        title = "sigmatch - High severity Sigma match"
    else:
        title = f"sigmatch - {top_level.title()} severity Sigma match"

    rule_titles = [rule.title for rule in relevant[:3]]
    if len(relevant) > 3:
        rule_titles.append(f"+{len(relevant) - 3} more")
    summary = " ".join(event_summary(event).splitlines())
    message_parts = [
        " | ".join(rule_titles),
        f"Event {event.event_id} - {event_type_name(event.event_id)}: {summary}",
    ]
    if event.computer:
        message_parts.append(f"Computer: {event.computer}")
    message = "\n".join(message_parts)
    if len(message) > 900:
        message = message[:897] + "..."
    return Notification(title=title, message=message, critical=critical)
