"""Display formatting for Sysmon events (Kestrel-only, no engine imports)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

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

# Fields sigmatch synthesises for the EventLog XML form.  They are not useful in
# the compact details grid.
SYNTHETIC_FIELDS = frozenset(
    {
        "EventID",
        "EventRecordID",
        "Channel",
        "Provider_Name",
        "ProviderName",
        "Computer",
        "TimeCreated",
        "Security_UserID",
        "UtcTime",
    }
)

# The fields that are actually useful to a human for each Sysmon event type.
# The order is significant: the compact card shows at most six of them.
_DETAIL_FIELDS: dict[int, tuple[str, ...]] = {
    1: ("Image", "CommandLine", "ParentImage", "User", "ParentCommandLine", "Hashes"),
    2: ("Image", "TargetFilename", "CreationUtcTime", "PreviousCreationUtcTime", "User"),
    3: (
        "Image",
        "DestinationIp",
        "DestinationPort",
        "DestinationHostname",
        "Protocol",
        "Initiated",
        "User",
    ),
    4: ("State", "Version", "SchemaVersion"),
    5: ("Image", "ProcessId", "User"),
    6: ("ImageLoaded", "Signature", "SignatureStatus", "Hashes", "Signed"),
    7: ("Image", "ImageLoaded", "Signature", "SignatureStatus", "Signed", "Hashes"),
    8: (
        "SourceImage",
        "TargetImage",
        "NewThreadId",
        "StartAddress",
        "StartModule",
        "StartFunction",
    ),
    9: ("Image", "Device", "Offset"),
    10: ("SourceImage", "TargetImage", "GrantedAccess", "CallTrace"),
    11: ("Image", "TargetFilename", "CreationUtcTime", "User"),
    12: ("EventType", "TargetObject", "Details", "Image", "User"),
    13: ("TargetObject", "Details", "Image", "User", "EventType"),
    14: ("TargetObject", "NewName", "Image", "User"),
    15: ("Image", "TargetFilename", "Hash", "Contents"),
    16: ("Configuration", "ConfigurationFileHash"),
    17: ("PipeName", "Image", "User"),
    18: ("PipeName", "Image", "User"),
    19: ("EventType", "Operation", "Query", "User"),
    20: ("EventType", "Operation", "Consumer", "Destination", "User"),
    21: ("EventType", "Operation", "Consumer", "Destination", "User"),
    22: ("QueryName", "QueryResults", "Image", "QueryStatus", "User"),
    23: ("Image", "TargetFilename", "User"),
    24: ("Image", "ClientInfo", "Hashes", "User"),
    25: ("Image", "Type", "User"),
    26: ("Image", "TargetFilename", "User"),
    27: ("Image", "TargetFilename", "User"),
    28: ("Image", "TargetFilename", "User"),
    29: ("Image", "TargetFilename", "User"),
}

_FALLBACK_FIELDS = (
    "Image",
    "TargetFilename",
    "TargetObject",
    "CommandLine",
    "QueryName",
    "PipeName",
    "DestinationIp",
)


def event_type_name(event_id: int) -> str:
    return EVENT_NAMES.get(event_id, f"Event {event_id}")


def _field(event: Any, name: str) -> str:
    value = event.get(name)
    return value.strip() if value else ""


def _join(*parts: str) -> str:
    return "  ".join(part for part in parts if part)


def event_summary(event: Any) -> str:
    """Return a compact, plain-language summary of a Sysmon event."""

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
    return " ".join(summary.split()) or "(no event data)"


def detail_fields(event: Any) -> list[tuple[str, str]]:
    """Return the 4-6 most useful ``(name, value)`` pairs for *event*.

    GUIDs, hashes and other noisy fields are deliberately omitted unless the
    event type has nothing more meaningful to show.
    """

    preferred = _DETAIL_FIELDS.get(event.event_id, _FALLBACK_FIELDS)
    fields: list[tuple[str, str]] = []
    seen: set[str] = set()
    for name in preferred:
        if name.casefold() in seen or name in SYNTHETIC_FIELDS:
            continue
        seen.add(name.casefold())
        value = _field(event, name)
        if value:
            fields.append((name, value))
        if len(fields) >= 6:
            break

    if len(fields) < 4:
        # Fill in a few extra useful fields for unusual events, without
        # turning the card into a raw dump.
        for name, value in event.data.items():
            if len(fields) >= 6:
                break
            if name in SYNTHETIC_FIELDS or name.casefold() in seen:
                continue
            text = str(value).strip()
            if not text:
                continue
            fields.append((name, text))
            seen.add(name.casefold())
    return fields


def relative_time(
    when: datetime | None, *, now: datetime | None = None
) -> str:
    """Return a short relative timestamp such as ``12s ago`` or ``3m ago``."""

    if when is None:
        return ""
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    reference = now or datetime.now(timezone.utc)
    if reference.tzinfo is None:
        reference = reference.replace(tzinfo=timezone.utc)
    delta = reference - when.astimezone(timezone.utc)
    seconds = int(delta.total_seconds())
    if seconds < 0:
        seconds = 0
    if seconds < 5:
        return "just now"
    if seconds < 60:
        return f"{seconds}s ago"
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes}m ago"
    hours = minutes // 60
    if hours < 24:
        return f"{hours}h ago"
    days = hours // 24
    if days < 7:
        return f"{days}d ago"
    return when.astimezone().strftime("%Y-%m-%d")


# Convenience alias used by some callers/tests.
format_relative_time = relative_time


def local_timestamp(when: datetime | None) -> str:
    if when is None:
        return ""
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return when.astimezone().strftime("%Y-%m-%d %H:%M:%S")


def format_alert_text(alert: Any) -> str:
    """Render an alert as readable plain text for the clipboard."""

    event = alert.event
    lines = [
        f"[{alert.severity.upper()}] {alert.rules[0].title if alert.rules else 'Alert'}",
        f"{event_type_name(event.event_id)}: {alert.summary}",
    ]
    timestamp = local_timestamp(event.timestamp)
    if timestamp:
        lines.append(f"Time: {timestamp} (local)")
    if event.computer:
        lines.append(f"Host: {event.computer}")
    if len(alert.rules) > 1:
        lines.append("")
        lines.append("Matched rules:")
        for rule in alert.rules:
            lines.append(f"  [{rule.level.upper()}] {rule.title}")
    fields = detail_fields(event)
    if fields:
        lines.append("")
        lines.append("Event fields:")
        width = max(len(name) for name, _ in fields)
        for name, value in fields:
            lines.append(f"  {name.ljust(width)}  {value}")
    return "\n".join(lines)


__all__ = [
    "EVENT_NAMES",
    "SYNTHETIC_FIELDS",
    "detail_fields",
    "event_summary",
    "event_type_name",
    "format_alert_text",
    "format_relative_time",
    "local_timestamp",
    "relative_time",
]
