"""Display formatting for Sysmon events (GUI-only, no rule engine imports)."""

from __future__ import annotations

from datetime import timezone
from typing import Any
from xml.sax.saxutils import escape, quoteattr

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

# Fields sigmatch synthesises for the EventLog XML form.  Rendered XML recreates
# them from the event instead of emitting them as EventData.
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
    }
)


def event_type_name(event_id: int) -> str:
    return EVENT_NAMES.get(event_id, f"Event {event_id}")


def _field(event: Any, name: str) -> str:
    value = event.get(name)
    return value.strip() if value else ""


def _join(*parts: str) -> str:
    return "  ".join(part for part in parts if part)


def event_summary(event: Any) -> str:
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


def render_event_xml(event: Any) -> str:
    """Render a compact EventLog-style XML document for *event*.

    ETW events have no source XML, so the desktop UI reconstructs one from the
    decoded fields (same shape as ``Get-WinEvent -ToXml()``).
    """

    stamp = ""
    if event.timestamp is not None:
        utc = event.timestamp.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f0Z")
        stamp = f"<TimeCreated SystemTime={quoteattr(utc)}/>"
    record = (
        f"<EventRecordID>{event.record_id}</EventRecordID>"
        if event.record_id is not None
        else ""
    )
    parts = [
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>",
        "<System>",
        f"<Provider Name={quoteattr(event.provider)}/>",
        f"<EventID>{event.event_id}</EventID>",
        record,
        stamp,
        f"<Channel>{escape(event.channel)}</Channel>",
        f"<Computer>{escape(event.computer)}</Computer>",
        "</System>",
        "<EventData>",
    ]
    for name, value in event.data.items():
        if name in SYNTHETIC_FIELDS:
            continue
        parts.append(f"<Data Name={quoteattr(name)}>{escape(value)}</Data>")
    parts += ["</EventData>", "</Event>"]
    return "".join(parts)


__all__ = [
    "EVENT_NAMES",
    "SYNTHETIC_FIELDS",
    "event_summary",
    "event_type_name",
    "render_event_xml",
]
