"""Headless Windows service support for sigmatch.

The service consumes the same Sysmon ETW provider as ``sigmatch live`` and the
desktop UI, but has no GUI of its own.  Alerts are written to the Windows
Application event log and a JSONL file, and high/critical matches are shown as
a message box in the active interactive session (services cannot create a
normal window in session 0).

Installation and control are exposed through ``sigmatch service ...``; the
module itself only needs pywin32 when that command is used.
"""

from __future__ import annotations

import ctypes
import json
import logging
import os
import re
import subprocess
import sys
import threading
import time
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

from . import __version__
from .alerts import Notification, alert_json, format_text, notification_payload
from .events import SYSMON_CHANNEL, SysmonEvent
from .rules import (
    LEVELS,
    LoadResult,
    Rule,
    RuleSet,
    default_rule_paths,
    expand_rule_paths,
    load_rules,
)
from .sources import EtwSource

try:  # pragma: no cover - exercised only on Windows with pywin32 installed
    import servicemanager
    import win32evtlog
    import win32evtlogutil
    import win32service
    import win32serviceutil

    _PYWIN32_AVAILABLE = True
    _PYWIN32_IMPORT_ERROR: BaseException | None = None
    _ServiceFramework = win32serviceutil.ServiceFramework
except ImportError as _exc:  # pragma: no cover - non-Windows / optional extra
    _PYWIN32_AVAILABLE = False
    _PYWIN32_IMPORT_ERROR = _exc
    servicemanager = None  # type: ignore[assignment]
    win32evtlog = None  # type: ignore[assignment]
    win32evtlogutil = None  # type: ignore[assignment]
    win32service = None  # type: ignore[assignment]
    win32serviceutil = None  # type: ignore[assignment]

    class _ServiceFramework:  # type: ignore[no-redef]
        """Fallback so the module can be imported without pywin32."""

        def __init__(self, args: Sequence[str]) -> None:
            self._args = args


DEFAULT_SERVICE_NAME = "sigmatch"
SERVICE_DISPLAY_NAME = "sigmatch Sysmon Sigma matcher"
SERVICE_DESCRIPTION = (
    "Matches SigmaHQ rules against live Microsoft Sysmon events and writes "
    "alerts to the Windows event log, a JSONL file and interactive desktop "
    "notifications."
)
SERVICE_CLASS_STRING = "sigmatch.service.SigmatchService"

PYWIN32_HELP = (
    "Install the optional service dependency with:\n"
    "    python -m pip install pywin32\n"
    "or reinstall sigmatch with the service extra:\n"
    '    python -m pip install -e ".[service]"'
)

EVENT_ID_ALERT = 1
EVENT_ID_INFO = 2
EVENT_ID_ERROR = 3

LOGGER_NAME = "sigmatch.service"
LOG_FORMAT = "%(asctime)s %(levelname)-8s %(message)s"

# WTS_CONNECTSTATE_CLASS.WTSActive
_WTS_ACTIVE = 0
# MB_OK | MB_ICONERROR/WARNING | MB_TOPMOST | MB_SETFOREGROUND
_MB_OK = 0x00000000
_MB_ICONERROR = 0x00000010
_MB_ICONWARNING = 0x00000030
_MB_TOPMOST = 0x00040000
_MB_SETFOREGROUND = 0x00010000


class ServiceError(RuntimeError):
    """A user-facing service installation or runtime error."""


class ServiceUnavailable(ServiceError):
    """The optional Windows service dependencies are not available."""


class ServiceConfigError(ServiceError):
    """The service configuration file is invalid."""


class ServiceStartupError(ServiceError):
    """The service could not start monitoring."""


# ---------------------------------------------------------------------------
# Paths and configuration
# ---------------------------------------------------------------------------


def _safe_name(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "_", name).strip("._")
    return cleaned or "service"


def program_data_dir() -> Path:
    """Return the machine-wide sigmatch data directory."""

    base = (
        os.environ.get("PROGRAMDATA")
        or os.environ.get("ALLUSERSPROFILE")
        or r"C:\ProgramData"
    )
    return Path(base) / "sigmatch"


def service_config_path(service_name: str = DEFAULT_SERVICE_NAME) -> Path:
    if service_name.casefold() == DEFAULT_SERVICE_NAME.casefold():
        return program_data_dir() / "service.json"
    return program_data_dir() / f"service-{_safe_name(service_name)}.json"


def default_alerts_path(service_name: str = DEFAULT_SERVICE_NAME) -> Path:
    if service_name.casefold() == DEFAULT_SERVICE_NAME.casefold():
        return program_data_dir() / "alerts.jsonl"
    return program_data_dir() / f"alerts-{_safe_name(service_name)}.jsonl"


def default_log_path(service_name: str = DEFAULT_SERVICE_NAME) -> Path:
    if service_name.casefold() == DEFAULT_SERVICE_NAME.casefold():
        return program_data_dir() / "service.log"
    return program_data_dir() / f"service-{_safe_name(service_name)}.log"


def default_event_source(service_name: str = DEFAULT_SERVICE_NAME) -> str:
    if service_name.casefold() == DEFAULT_SERVICE_NAME.casefold():
        return "sigmatch"
    return _safe_name(service_name)


def _absolute_path(value: str | Path, base: Path | None = None) -> str:
    path = Path(os.path.expandvars(str(value))).expanduser()
    if not path.is_absolute():
        path = (base or Path.cwd()) / path
    return str(path)


def _string_list(value: Any, default: Sequence[str] = ()) -> list[str]:
    if value is None:
        return list(default)
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value if item is not None]
    raise ServiceConfigError(f"expected a string or list of strings, got {type(value).__name__}")


def _optional_int(value: Any, name: str) -> int | None:
    if value is None or value == "":
        return None
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise ServiceConfigError(f"{name} must be an integer") from exc
    if parsed <= 0:
        raise ServiceConfigError(f"{name} must be greater than zero")
    return parsed


def _float(value: Any, name: str, default: float) -> float:
    if value is None or value == "":
        return default
    try:
        return float(value)
    except (TypeError, ValueError) as exc:
        raise ServiceConfigError(f"{name} must be a number") from exc


def _bool(value: Any, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().casefold()
    if text in {"1", "true", "yes", "on", "enabled"}:
        return True
    if text in {"0", "false", "no", "off", "disabled"}:
        return False
    return default


@dataclass
class ServiceConfig:
    """JSON-serialisable configuration used by the background service."""

    service_name: str = DEFAULT_SERVICE_NAME
    rules: list[str] = field(default_factory=list)
    all_rule_sets: bool = False
    min_level: str | None = None
    statuses: list[str] = field(default_factory=list)
    json_out: str = ""
    event_log: bool = True
    event_source: str = ""
    notify: bool = True
    notify_min_level: str = "high"
    notify_cooldown: float = 2.0
    notify_timeout_ms: int = 15_000
    log_file: str = ""
    log_level: str = "INFO"
    max_events: int | None = None
    channel: str = SYSMON_CHANNEL
    poll_interval: float = 0.001

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(
        cls,
        data: Mapping[str, Any],
        *,
        base: Path | None = None,
        service_name: str | None = None,
    ) -> ServiceConfig:
        if not isinstance(data, Mapping):
            raise ServiceConfigError("the service configuration must be a JSON object")

        name = service_name or str(data.get("service_name") or DEFAULT_SERVICE_NAME)
        config = default_service_config(name)
        config.service_name = name

        if "rules" in data:
            config.rules = _string_list(data.get("rules"))
        if "all_rule_sets" in data:
            config.all_rule_sets = _bool(data.get("all_rule_sets"), config.all_rule_sets)
        if "min_level" in data:
            raw_level = data.get("min_level")
            if raw_level in (None, "", "none", "off"):
                config.min_level = None
            else:
                level = str(raw_level).strip().lower()
                if level not in LEVELS:
                    raise ServiceConfigError(f"unknown min_level: {raw_level!r}")
                config.min_level = level
        if "statuses" in data:
            config.statuses = [
                item.strip().lower()
                for item in _string_list(data.get("statuses"))
                if item.strip()
            ]
        if "json_out" in data:
            value = data.get("json_out")
            config.json_out = str(value) if value else ""
        if "event_log" in data:
            config.event_log = _bool(data.get("event_log"), config.event_log)
        if "event_source" in data:
            value = data.get("event_source")
            config.event_source = str(value).strip() if value else ""
        if "notify" in data:
            config.notify = _bool(data.get("notify"), config.notify)
        if "notify_min_level" in data or "notify_level" in data:
            raw_level = data.get("notify_min_level", data.get("notify_level"))
            level = str(raw_level or "").strip().lower()
            if level in {"", "off", "none", "disabled"}:
                config.notify = False
                config.notify_min_level = "off"
            elif level not in LEVELS:
                raise ServiceConfigError(f"unknown notify_min_level: {raw_level!r}")
            else:
                config.notify_min_level = level
        if "notify_cooldown" in data:
            config.notify_cooldown = max(
                0.0, _float(data.get("notify_cooldown"), "notify_cooldown", 2.0)
            )
        if "notify_timeout_ms" in data:
            value = _optional_int(data.get("notify_timeout_ms"), "notify_timeout_ms")
            config.notify_timeout_ms = value if value is not None else 15_000
        if "log_file" in data:
            value = data.get("log_file")
            config.log_file = str(value) if value else ""
        if "log_level" in data:
            level = str(data.get("log_level") or "INFO").strip().upper()
            if level not in {"CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG"}:
                raise ServiceConfigError(f"unknown log_level: {level!r}")
            config.log_level = level
        if "max_events" in data:
            config.max_events = _optional_int(data.get("max_events"), "max_events")
        if "channel" in data:
            value = data.get("channel")
            config.channel = str(value).strip() if value else SYSMON_CHANNEL
        if "poll_interval" in data:
            config.poll_interval = max(
                0.0001, _float(data.get("poll_interval"), "poll_interval", 0.001)
            )

        if not config.rules:
            config.rules = [str(path) for path in default_rule_paths()]
        if not config.json_out:
            config.json_out = str(default_alerts_path(name))
        if not config.log_file:
            config.log_file = str(default_log_path(name))
        if not config.event_source:
            config.event_source = default_event_source(name)

        normalize_config_paths(config, base=base or Path.cwd())
        _validate_config(config)
        return config


def _validate_config(config: ServiceConfig) -> None:
    if config.min_level is not None and config.min_level not in LEVELS:
        raise ServiceConfigError(f"unknown min_level: {config.min_level!r}")
    if config.notify_min_level not in {*LEVELS, "off"}:
        raise ServiceConfigError(
            f"unknown notify_min_level: {config.notify_min_level!r}"
        )
    if not config.rules:
        raise ServiceConfigError("no rule paths are configured")
    if not config.channel:
        raise ServiceConfigError("the Sysmon channel cannot be empty")
    if config.max_events is not None and config.max_events <= 0:
        raise ServiceConfigError("max_events must be greater than zero")
    if config.notify_cooldown < 0:
        raise ServiceConfigError("notify_cooldown cannot be negative")
    if config.poll_interval <= 0:
        raise ServiceConfigError("poll_interval must be greater than zero")


def normalize_config_paths(
    config: ServiceConfig, *, base: Path | None = None
) -> ServiceConfig:
    config.rules = [_absolute_path(path, base) for path in config.rules]
    if config.json_out:
        config.json_out = _absolute_path(config.json_out, base)
    if config.log_file:
        config.log_file = _absolute_path(config.log_file, base)
    return config


def default_service_config(
    service_name: str = DEFAULT_SERVICE_NAME,
    *,
    rules: Sequence[str] | None = None,
) -> ServiceConfig:
    return ServiceConfig(
        service_name=service_name,
        rules=[str(path) for path in (rules or default_rule_paths())],
        json_out=str(default_alerts_path(service_name)),
        event_source=default_event_source(service_name),
        log_file=str(default_log_path(service_name)),
    )


def load_service_config(
    path: str | Path | None = None,
    service_name: str = DEFAULT_SERVICE_NAME,
) -> ServiceConfig:
    config_path = Path(path) if path is not None else service_config_path(service_name)
    if not config_path.is_file():
        return default_service_config(service_name)
    try:
        data = json.loads(config_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ServiceConfigError(f"cannot read service configuration {config_path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ServiceConfigError(
            f"invalid JSON in service configuration {config_path}: {exc}"
        ) from exc
    return ServiceConfig.from_dict(
        data,
        base=config_path.parent,
        service_name=service_name,
    )


def write_service_config(path: str | Path, config: ServiceConfig) -> Path:
    config_path = Path(path)
    config_path.parent.mkdir(parents=True, exist_ok=True)
    temporary = config_path.with_name(config_path.name + ".tmp")
    temporary.write_text(
        json.dumps(config.to_dict(), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    os.replace(temporary, config_path)
    return config_path


# ---------------------------------------------------------------------------
# Logging and Windows event log
# ---------------------------------------------------------------------------


def setup_logging(
    config: ServiceConfig,
    service_name: str = DEFAULT_SERVICE_NAME,
    *,
    foreground: bool = False,
) -> logging.Logger:
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(getattr(logging, config.log_level, logging.INFO))
    logger.propagate = False
    for handler in list(logger.handlers):
        try:
            handler.close()
        except Exception:
            pass
        logger.removeHandler(handler)

    formatter = logging.Formatter(LOG_FORMAT)
    if config.log_file:
        try:
            path = Path(config.log_file)
            path.parent.mkdir(parents=True, exist_ok=True)
            file_handler = RotatingFileHandler(
                path,
                maxBytes=5 * 1024 * 1024,
                backupCount=3,
                encoding="utf-8",
            )
            file_handler.setFormatter(formatter)
            logger.addHandler(file_handler)
        except OSError as exc:
            logger.addHandler(logging.NullHandler())
            logger.warning("cannot open service log %s: %s", config.log_file, exc)

    if foreground:
        stream = sys.stderr
        if stream is not None:
            stream_handler = logging.StreamHandler(stream)
            stream_handler.setFormatter(formatter)
            logger.addHandler(stream_handler)

    if not logger.handlers:
        logger.addHandler(logging.NullHandler())
    return logger


class EventLogWriter:
    """Write service alerts/messages to the Windows Application event log."""

    def __init__(
        self,
        source: str,
        *,
        enabled: bool = True,
        logger: logging.Logger | None = None,
    ) -> None:
        self.source = source or DEFAULT_SERVICE_NAME
        self.enabled = enabled
        self.logger = logger or logging.getLogger(LOGGER_NAME)
        self._last_failure_log = 0.0

    def ensure_registered(self) -> bool:
        if not self.enabled:
            return False
        if not _PYWIN32_AVAILABLE:
            self.logger.warning(
                "pywin32 is not available; Windows event log alerts are disabled"
            )
            return False
        try:
            win32evtlogutil.AddSourceToRegistry(self.source, win32evtlog.__file__)
            return True
        except Exception as exc:  # pragma: no cover - registry/permission failure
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
        if not self.enabled or not _PYWIN32_AVAILABLE:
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
        except Exception as exc:  # pragma: no cover - event log failure
            now = time.monotonic()
            if now - self._last_failure_log >= 60:
                self._last_failure_log = now
                self.logger.warning(
                    "cannot write to Windows event log source %r: %s",
                    self.source,
                    exc,
                )
            return False


def register_event_source(source: str) -> bool:
    writer = EventLogWriter(source, enabled=True)
    return writer.ensure_registered()


def remove_event_source(source: str) -> None:
    if not _PYWIN32_AVAILABLE or not source:
        return
    try:
        win32evtlogutil.RemoveSourceFromRegistry(source)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Interactive desktop notifications (session 0 services cannot show windows)
# ---------------------------------------------------------------------------


def send_desktop_message(
    title: str,
    message: str,
    *,
    critical: bool = False,
    timeout_ms: int = 15_000,
) -> int:
    """Show a message box in every active interactive session.

    ``WTSSendMessageW`` is the supported way for a service to display a message
    to a logged-on user.  It returns the number of sessions that accepted the
    message.  A return value of 0 means no interactive session was available
    (or the call failed); the event log/JSONL alert remains the durable record.
    """

    if sys.platform != "win32":
        return 0
    try:
        from ctypes import wintypes

        wtsapi32 = ctypes.WinDLL("wtsapi32", use_last_error=True)

        class WTS_SESSION_INFO(ctypes.Structure):
            _fields_ = [
                ("SessionId", wintypes.DWORD),
                ("pWinStationName", wintypes.LPWSTR),
                ("State", wintypes.DWORD),
            ]

        wtsapi32.WTSEnumerateSessionsW.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.POINTER(WTS_SESSION_INFO)),
            ctypes.POINTER(wintypes.DWORD),
        ]
        wtsapi32.WTSEnumerateSessionsW.restype = wintypes.BOOL
        wtsapi32.WTSFreeMemory.argtypes = [ctypes.c_void_p]
        wtsapi32.WTSFreeMemory.restype = None
        wtsapi32.WTSSendMessageW.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            wintypes.BOOL,
        ]
        wtsapi32.WTSSendMessageW.restype = wintypes.BOOL

        sessions = ctypes.POINTER(WTS_SESSION_INFO)()
        count = wintypes.DWORD()
        if not wtsapi32.WTSEnumerateSessionsW(
            None, 0, 1, ctypes.byref(sessions), ctypes.byref(count)
        ):
            return 0

        style = (
            _MB_OK
            | (_MB_ICONERROR if critical else _MB_ICONWARNING)
            | _MB_TOPMOST
            | _MB_SETFOREGROUND
        )
        title_length = len(title.encode("utf-16-le"))
        message_length = len(message.encode("utf-16-le"))
        delivered = 0
        try:
            for index in range(count.value):
                session = sessions[index]
                if int(session.State) != _WTS_ACTIVE:
                    continue
                response = wintypes.DWORD()
                ok = wtsapi32.WTSSendMessageW(
                    None,
                    session.SessionId,
                    title,
                    title_length,
                    message,
                    message_length,
                    style,
                    max(0, int(timeout_ms)),
                    ctypes.byref(response),
                    False,  # do not block the service while the box is open
                )
                if ok:
                    delivered += 1
        finally:
            wtsapi32.WTSFreeMemory(sessions)
        return delivered
    except Exception:
        return 0


class DesktopNotifier:
    """Rate-limited desktop notification sink."""

    def __init__(
        self,
        *,
        enabled: bool = True,
        cooldown: float = 2.0,
        timeout_ms: int = 15_000,
        logger: logging.Logger | None = None,
    ) -> None:
        self.enabled = enabled
        self.cooldown = max(0.0, float(cooldown))
        self.timeout_ms = max(0, int(timeout_ms))
        self.logger = logger or logging.getLogger(LOGGER_NAME)
        self._last_notification = 0.0

    def notify(self, notification: Notification) -> int:
        if not self.enabled:
            return 0
        now = time.monotonic()
        if self.cooldown and now - self._last_notification < self.cooldown:
            return 0
        self._last_notification = now
        delivered = send_desktop_message(
            notification.title,
            notification.message,
            critical=notification.critical,
            timeout_ms=self.timeout_ms,
        )
        if delivered == 0:
            self.logger.debug(
                "no active interactive session accepted desktop notification"
            )
        return delivered


# ---------------------------------------------------------------------------
# Alert pipeline
# ---------------------------------------------------------------------------


class AlertEngine:
    """Write every match to the event log/JSONL and notify on important ones."""

    def __init__(
        self,
        config: ServiceConfig,
        logger: logging.Logger,
        *,
        event_log: EventLogWriter | None = None,
        notifier: DesktopNotifier | None = None,
    ) -> None:
        self.config = config
        self.logger = logger
        self.event_log = event_log or EventLogWriter(
            config.event_source,
            enabled=config.event_log,
            logger=logger,
        )
        self.notifier = notifier or DesktopNotifier(
            enabled=config.notify,
            cooldown=config.notify_cooldown,
            timeout_ms=config.notify_timeout_ms,
            logger=logger,
        )
        self._json_file = None
        self._json_failures = 0
        self._open_json()

    def _open_json(self) -> None:
        if not self.config.json_out:
            return
        try:
            path = Path(self.config.json_out)
            path.parent.mkdir(parents=True, exist_ok=True)
            self._json_file = path.open("a", encoding="utf-8", buffering=1)
        except OSError as exc:
            self.logger.error(
                "cannot open alert file %s: %s", self.config.json_out, exc
            )
            self._json_file = None

    def _write_json(self, lines: Sequence[str]) -> None:
        if self._json_file is None:
            return
        try:
            for line in lines:
                self._json_file.write(line + "\n")
            self._json_file.flush()
        except OSError as exc:
            self._json_failures += 1
            self.logger.error("cannot write alert file %s: %s", self.config.json_out, exc)
            try:
                self._json_file.close()
            except Exception:
                pass
            self._json_file = None

    def emit(self, event: SysmonEvent, rules: Sequence[Rule]) -> int:
        matched = list(rules)
        if not matched:
            return 0

        lines: list[str] = []
        for rule in matched:
            text = format_text(rule, event)
            line = alert_json(rule, event)
            lines.append(line)
            self.event_log.write(text, level=rule.level, data=line)

        self._write_json(lines)

        notification = notification_payload(
            matched,
            event,
            self.config.notify_min_level if self.config.notify else "off",
        )
        if notification is not None:
            self.notifier.notify(notification)
        return len(matched)

    def close(self) -> None:
        if self._json_file is not None:
            try:
                self._json_file.close()
            except Exception:
                pass
            self._json_file = None


# ---------------------------------------------------------------------------
# Monitoring loop (shared by the service and `service debug`)
# ---------------------------------------------------------------------------


def _load_monitor_rules(
    config: ServiceConfig, logger: logging.Logger
) -> tuple[RuleSet, LoadResult, list[str]]:
    paths = expand_rule_paths(config.rules, all_rule_sets=config.all_rule_sets)
    expanded = [str(path) for path in paths]
    logger.info(
        "Loading Sigma rules from %d path(s): %s",
        len(expanded),
        ", ".join(expanded),
    )
    result = load_rules(
        expanded,
        min_level=config.min_level,
        statuses=config.statuses or None,
    )
    if not result.rules:
        detail = (
            f"No Sysmon-compatible Sigma rules were loaded from "
            f"{', '.join(expanded)}."
        )
        if result.errors:
            detail += f" {len(result.errors)} rule file(s) failed to load."
        raise ServiceStartupError(detail)

    logger.info(
        "Loaded %d Sysmon rules from %d files",
        len(result.rules),
        result.files_scanned,
    )
    if result.errors:
        logger.warning("%d rule file(s) failed to load", len(result.errors))
        for error in result.errors[:10]:
            logger.warning("  %s: %s", error.path, error.message)
        if len(result.errors) > 10:
            logger.warning("  ... and %d more", len(result.errors) - 10)
    if result.duplicates:
        logger.warning("%d duplicate rule id(s) were skipped", result.duplicates)
    return RuleSet(result.rules), result, expanded


def _log_stats(
    logger: logging.Logger,
    started: float,
    events: int,
    matches: int,
    event_ids: Counter[int],
    rule_counts: Counter[str],
) -> None:
    elapsed = max(0.0, time.monotonic() - started)
    rate = events / elapsed if elapsed else 0.0
    logger.info(
        "stats: events=%d matches=%d elapsed=%.1fs rate=%.1f/s",
        events,
        matches,
        elapsed,
        rate,
    )
    if event_ids:
        logger.info(
            "events by id: %s",
            ", ".join(f"{eid}:{count}" for eid, count in event_ids.most_common(8)),
        )
    if rule_counts:
        logger.info(
            "top rules: %s",
            ", ".join(f"{count}x {title}" for title, count in rule_counts.most_common(8)),
        )


def _stop_etw_session(session_name: str) -> None:
    """Best-effort stop of a stale real-time ETW session from a previous run."""

    if sys.platform != "win32" or not session_name:
        return
    try:
        subprocess.run(
            ["logman", "stop", session_name, "-ets"],
            capture_output=True,
            text=True,
            timeout=15,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError):
        pass


def run_monitor(
    config: ServiceConfig,
    stop_event: threading.Event,
    logger: logging.Logger,
    *,
    session_name: str | None = None,
    cleanup_session: bool = False,
) -> int:
    """Run the live monitor until *stop_event* is set or an error occurs."""

    if stop_event.is_set():
        return 0

    source: EtwSource | None = None
    engine: AlertEngine | None = None
    stats_started = time.monotonic()
    events = 0
    matches = 0
    event_ids: Counter[int] = Counter()
    rule_counts: Counter[str] = Counter()
    last_stats = stats_started

    try:
        # Start ETW before compiling rules so events written during a cold rule
        # load are queued by the consumer instead of being missed.
        if cleanup_session and session_name:
            # A hard-killed service can leave its real-time ETW session behind.
            # Stop it before reusing the stable service session name.
            _stop_etw_session(session_name)
        source = EtwSource(
            config.channel,
            stop_event=stop_event,
            poll_interval=config.poll_interval,
            session_name=session_name,
        )
        source.start()
        logger.info("Sysmon ETW trace session started")
        if stop_event.is_set():
            return 0

        ruleset, _result, _paths = _load_monitor_rules(config, logger)
        engine = AlertEngine(config, logger)
        engine.event_log.ensure_registered()
        logger.info(
            "Monitoring %s; alerts -> event log=%s, json=%s, notify=%s (%s)",
            config.channel,
            "yes" if config.event_log else "no",
            config.json_out or "disabled",
            "yes" if config.notify else "no",
            config.notify_min_level,
        )

        while not stop_event.is_set():
            for event in source:
                if stop_event.is_set():
                    break
                events += 1
                event_ids[event.event_id] += 1
                try:
                    matched = list(ruleset.match(event.event_id, event.lookup))
                    if matched:
                        matches += engine.emit(event, matched)
                        for rule in matched:
                            rule_counts[rule.title] += 1
                except Exception:
                    logger.exception(
                        "failed to process Sysmon event %s", event.event_id
                    )

                if config.max_events is not None and events >= config.max_events:
                    logger.info("Reached max_events=%d; stopping", config.max_events)
                    stop_event.set()
                    break

                now = time.monotonic()
                if now - last_stats >= 60:
                    _log_stats(
                        logger,
                        stats_started,
                        events,
                        matches,
                        event_ids,
                        rule_counts,
                    )
                    last_stats = now

            # The ETW iterator only ends when stop_event/duration is reached.
            break
    finally:
        if engine is not None:
            engine.close()
        if source is not None:
            source.close()
        _log_stats(logger, stats_started, events, matches, event_ids, rule_counts)
    return 0


# ---------------------------------------------------------------------------
# Windows service class
# ---------------------------------------------------------------------------


def is_admin() -> bool:
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _require_windows_service_support() -> None:
    if sys.platform != "win32":
        raise ServiceUnavailable("the sigmatch Windows service is only available on Windows")
    if not _PYWIN32_AVAILABLE:
        raise ServiceUnavailable(
            "the sigmatch Windows service requires pywin32"
            + (f" ({_PYWIN32_IMPORT_ERROR})" if _PYWIN32_IMPORT_ERROR else "")
            + ".\n\n"
            + PYWIN32_HELP
        )


def _require_admin() -> None:
    if not is_admin():
        raise ServiceError(
            "installing or controlling a Windows service requires administrator "
            "rights. Open an elevated Command Prompt (Run as administrator) and "
            "try again."
        )


class SigmatchService(_ServiceFramework):
    """pywin32 service host entry point."""

    _svc_name_ = DEFAULT_SERVICE_NAME
    _svc_display_name_ = SERVICE_DISPLAY_NAME
    _svc_description_ = SERVICE_DESCRIPTION

    def __init__(self, args: Sequence[str]) -> None:
        _require_windows_service_support()
        self._service_name = str(args[0]) if args else DEFAULT_SERVICE_NAME
        self._svc_name_ = self._service_name
        self._stop_event = threading.Event()
        self._logger = logging.getLogger(LOGGER_NAME)
        super().__init__(args)

    def SvcStop(self) -> None:
        try:
            self.ReportServiceStatus(
                win32service.SERVICE_STOP_PENDING,
                waitHint=15_000,
            )
        except Exception:
            pass
        self._logger.info("Stop requested")
        self._stop_event.set()

    def SvcShutdown(self) -> None:
        self.SvcStop()

    def SvcDoRun(self) -> None:
        event_log: EventLogWriter | None = None
        config: ServiceConfig | None = None
        try:
            config_path = read_service_config_path(self._service_name)
            config = load_service_config(config_path, self._service_name)
            self._logger = setup_logging(config, self._service_name)
            self._logger.info(
                "Starting sigmatch service %s (version %s); config=%s",
                self._service_name,
                __version__,
                config_path,
            )
            event_log = EventLogWriter(
                config.event_source,
                enabled=config.event_log,
                logger=self._logger,
            )
            event_log.ensure_registered()
            if servicemanager is not None:
                try:
                    servicemanager.SetEventSourceName(config.event_source)
                except Exception:
                    pass
            event_log.write(
                f"sigmatch service {self._service_name} started (version {__version__})",
                level="info",
            )
            run_monitor(
                config,
                self._stop_event,
                self._logger,
                session_name=(
                    "sigmatch-sysmon-service-"
                    + _safe_name(self._service_name)
                ),
                cleanup_session=True,
            )
            self._logger.info("sigmatch service stopped")
            event_log.write(
                f"sigmatch service {self._service_name} stopped",
                level="info",
            )
        except Exception as exc:
            self._logger.exception("sigmatch service failed")
            if event_log is not None:
                event_log.write(
                    f"sigmatch service {self._service_name} failed: "
                    f"{type(exc).__name__}: {exc}",
                    level="error",
                )
            if servicemanager is not None:
                try:
                    servicemanager.LogErrorMsg(
                        f"sigmatch service {self._service_name} failed: "
                        f"{type(exc).__name__}: {exc}"
                    )
                except Exception:
                    pass
            raise


# ---------------------------------------------------------------------------
# Service control helpers
# ---------------------------------------------------------------------------


def _service_error_code(exc: BaseException) -> int | None:
    for name in ("winerror", "winerror_code"):
        value = getattr(exc, name, None)
        if value is not None:
            try:
                return int(value)
            except (TypeError, ValueError):
                pass
    return None


def service_exists(service_name: str = DEFAULT_SERVICE_NAME) -> bool:
    _require_windows_service_support()
    try:
        win32serviceutil.QueryServiceStatus(service_name)
        return True
    except Exception as exc:
        if _service_error_code(exc) == 1060:  # ERROR_SERVICE_DOES_NOT_EXIST
            return False
        raise


def service_state(service_name: str = DEFAULT_SERVICE_NAME) -> int | None:
    if not service_exists(service_name):
        return None
    status = win32serviceutil.QueryServiceStatus(service_name)
    return int(status[1])


_STATE_NAMES = {
    win32service.SERVICE_STOPPED if _PYWIN32_AVAILABLE else 1: "STOPPED",
    win32service.SERVICE_START_PENDING if _PYWIN32_AVAILABLE else 2: "START_PENDING",
    win32service.SERVICE_STOP_PENDING if _PYWIN32_AVAILABLE else 3: "STOP_PENDING",
    win32service.SERVICE_RUNNING if _PYWIN32_AVAILABLE else 4: "RUNNING",
    win32service.SERVICE_CONTINUE_PENDING if _PYWIN32_AVAILABLE else 5: "CONTINUE_PENDING",
    win32service.SERVICE_PAUSE_PENDING if _PYWIN32_AVAILABLE else 6: "PAUSE_PENDING",
    win32service.SERVICE_PAUSED if _PYWIN32_AVAILABLE else 7: "PAUSED",
}


def service_state_name(state: int | None) -> str:
    if state is None:
        return "NOT INSTALLED"
    return _STATE_NAMES.get(state, f"UNKNOWN({state})")


def wait_for_service_state(
    service_name: str,
    expected: int,
    *,
    timeout: float = 30.0,
) -> None:
    deadline = time.monotonic() + timeout
    last_state: int | None = None
    while time.monotonic() < deadline:
        last_state = service_state(service_name)
        if last_state == expected:
            return
        time.sleep(0.25)
    raise ServiceError(
        f"service {service_name!r} did not reach {service_state_name(expected)} "
        f"within {timeout:.0f}s (last state: {service_state_name(last_state)})"
    )


def start_service(service_name: str = DEFAULT_SERVICE_NAME) -> None:
    _require_windows_service_support()
    state = service_state(service_name)
    if state is None:
        raise ServiceError(f"service {service_name!r} is not installed")
    if state == win32service.SERVICE_RUNNING:
        return
    if state in {
        win32service.SERVICE_START_PENDING,
        win32service.SERVICE_CONTINUE_PENDING,
    }:
        wait_for_service_state(service_name, win32service.SERVICE_RUNNING)
        return
    if state in {
        win32service.SERVICE_STOP_PENDING,
        win32service.SERVICE_PAUSE_PENDING,
    }:
        wait_for_service_state(service_name, win32service.SERVICE_STOPPED)
    win32serviceutil.StartService(service_name)
    wait_for_service_state(service_name, win32service.SERVICE_RUNNING)


def stop_service(service_name: str = DEFAULT_SERVICE_NAME) -> None:
    _require_windows_service_support()
    state = service_state(service_name)
    if state is None:
        raise ServiceError(f"service {service_name!r} is not installed")
    if state == win32service.SERVICE_STOPPED:
        return
    if state in {
        win32service.SERVICE_START_PENDING,
        win32service.SERVICE_CONTINUE_PENDING,
    }:
        wait_for_service_state(service_name, win32service.SERVICE_RUNNING)
    if state in {
        win32service.SERVICE_STOP_PENDING,
        win32service.SERVICE_PAUSE_PENDING,
    }:
        wait_for_service_state(service_name, win32service.SERVICE_STOPPED)
        return
    win32serviceutil.StopService(service_name)
    wait_for_service_state(service_name, win32service.SERVICE_STOPPED)


def restart_service(service_name: str = DEFAULT_SERVICE_NAME) -> None:
    stop_service(service_name)
    start_service(service_name)


def _service_key(service_name: str, suffix: str = "") -> str:
    key = rf"SYSTEM\CurrentControlSet\Services\{service_name}"
    return f"{key}\\{suffix}" if suffix else key


def read_service_config_path(service_name: str = DEFAULT_SERVICE_NAME) -> Path:
    """Return the ConfigPath stored under the service's Parameters key."""

    if sys.platform == "win32":
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                _service_key(service_name, "Parameters"),
            ) as key:
                value, _kind = winreg.QueryValueEx(key, "ConfigPath")
                if value:
                    return Path(str(value))
        except (OSError, ImportError, ValueError):
            pass
    return service_config_path(service_name)


def read_service_python_class(service_name: str) -> str | None:
    """Return the PythonClass registry value for an installed service."""

    if sys.platform != "win32":
        return None
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            _service_key(service_name, "PythonClass"),
        ) as key:
            value, _kind = winreg.QueryValueEx(key, "")
            return str(value) if value else None
    except (OSError, ImportError, ValueError):
        return None


def is_sigmatch_service(service_name: str) -> bool:
    python_class = (read_service_python_class(service_name) or "").casefold()
    return python_class.startswith("sigmatch.")


def write_service_config_path(service_name: str, config_path: str | Path) -> None:
    if sys.platform != "win32":
        return
    import winreg

    with winreg.CreateKeyEx(
        winreg.HKEY_LOCAL_MACHINE,
        _service_key(service_name, "Parameters"),
        0,
        winreg.KEY_WRITE,
    ) as key:
        winreg.SetValueEx(
            key,
            "ConfigPath",
            0,
            winreg.REG_SZ,
            str(config_path),
        )


def package_parent_path() -> Path:
    """Return the directory that must be on sys.path to import sigmatch."""

    return Path(__file__).resolve().parent.parent


def write_service_environment(service_name: str) -> None:
    """Make the current sigmatch package importable by pythonservice.exe.

    A normal ``pip install`` puts sigmatch in site-packages, which the pywin32
    service host already searches.  Editable/source installs can live anywhere,
    and pythonservice.exe does not inherit the installer's working directory.
    Windows services support a per-service Environment block, so put the
    package parent on PYTHONPATH there.  Existing environment entries are kept.
    """

    if sys.platform != "win32":
        return
    import winreg

    package_parent = str(package_parent_path())
    with winreg.CreateKeyEx(
        winreg.HKEY_LOCAL_MACHINE,
        _service_key(service_name),
        0,
        winreg.KEY_READ | winreg.KEY_WRITE,
    ) as key:
        existing: list[str] = []
        try:
            value, kind = winreg.QueryValueEx(key, "Environment")
            if kind == winreg.REG_MULTI_SZ:
                existing = [str(item) for item in value]
            elif isinstance(value, str):
                existing = [line for line in value.splitlines() if line]
        except OSError:
            pass

        preserved = [
            item
            for item in existing
            if not item.upper().startswith("PYTHONPATH=")
        ]
        python_path = package_parent
        for item in existing:
            if item.upper().startswith("PYTHONPATH="):
                previous = item.split("=", 1)[1]
                if previous:
                    python_path = python_path + os.pathsep + previous
                break
        preserved.insert(0, "PYTHONPATH=" + python_path)
        winreg.SetValueEx(
            key,
            "Environment",
            0,
            winreg.REG_MULTI_SZ,
            preserved,
        )


def configure_service_recovery(service_name: str) -> bool:
    """Ask the SCM to restart the service after unexpected failures."""

    if sys.platform != "win32":
        return False
    sc = "sc.exe"
    try:
        completed = subprocess.run(
            [
                sc,
                "failure",
                service_name,
                "reset=",
                "86400",
                "actions=",
                "restart/5000/restart/10000/restart/30000",
            ],
            capture_output=True,
            text=True,
            timeout=30,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return completed.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _start_type(value: str) -> tuple[int, bool | None]:
    value = (value or "auto").casefold()
    if value == "delayed":
        return win32service.SERVICE_AUTO_START, True
    if value == "manual":
        return win32service.SERVICE_DEMAND_START, None
    if value == "disabled":
        return win32service.SERVICE_DISABLED, None
    return win32service.SERVICE_AUTO_START, False


def _flatten_rule_args(values: Sequence[Sequence[str]] | None) -> list[str]:
    if not values:
        return []
    return [item for group in values for item in group]


def build_service_config(args: Any, service_name: str) -> ServiceConfig:
    """Build and validate a ServiceConfig from parsed install arguments."""

    rules = _flatten_rule_args(getattr(args, "rules", None))
    if not rules:
        rules = [str(path) for path in default_rule_paths()]
    notify_level = str(getattr(args, "notify_level", "high") or "high").casefold()
    notify = not bool(getattr(args, "no_notify", False))
    if notify_level in {"off", "none", "disabled"}:
        notify = False

    config = ServiceConfig(
        service_name=service_name,
        rules=rules,
        all_rule_sets=bool(getattr(args, "all_rule_sets", False)),
        min_level=getattr(args, "min_level", None),
        statuses=list(getattr(args, "status", None) or []),
        json_out=str(getattr(args, "json_out", None) or default_alerts_path(service_name)),
        event_log=not bool(getattr(args, "no_event_log", False)),
        event_source=default_event_source(service_name),
        notify=notify,
        notify_min_level=notify_level,
        notify_cooldown=max(
            0.0, float(getattr(args, "notify_cooldown", 2.0) or 0.0)
        ),
        log_file=str(getattr(args, "log_file", None) or default_log_path(service_name)),
        log_level=str(getattr(args, "log_level", "INFO") or "INFO").upper(),
        max_events=getattr(args, "max_events", None),
        channel=str(getattr(args, "channel", None) or SYSMON_CHANNEL),
    )
    normalize_config_paths(config, base=Path.cwd())
    _validate_config(config)

    expanded = expand_rule_paths(config.rules, all_rule_sets=config.all_rule_sets)
    missing = [str(path) for path in expanded if not path.exists()]
    if len(missing) == len(expanded):
        raise ServiceConfigError(
            "none of the configured rule paths exist:\n"
            + "\n".join(f"  - {path}" for path in missing)
        )
    return config


def install_service(args: Any) -> int:
    _require_windows_service_support()
    _require_admin()

    service_name = str(getattr(args, "service_name", None) or DEFAULT_SERVICE_NAME)
    display_name = str(
        getattr(args, "display_name", None)
        or (
            SERVICE_DISPLAY_NAME
            if service_name.casefold() == DEFAULT_SERVICE_NAME.casefold()
            else f"sigmatch ({service_name})"
        )
    )
    config = build_service_config(args, service_name)
    config_path = Path(
        getattr(args, "config", None) or service_config_path(service_name)
    )
    config_path = Path(_absolute_path(config_path))

    start_type, delayed = _start_type(str(getattr(args, "startup", "auto") or "auto"))
    user_name = getattr(args, "username", None) or None
    password = getattr(args, "password", None) or None
    if user_name and not password:
        raise ServiceError("--password is required when --username is supplied")

    existed = service_exists(service_name)
    if existed and not is_sigmatch_service(service_name):
        raise ServiceError(
            f"a service named {service_name!r} already exists but is not a "
            "sigmatch service. Choose another --service-name."
        )

    # Write the configuration before stopping a running service, so a bad
    # path or permission error leaves the old instance untouched.
    try:
        config_path = write_service_config(config_path, config)
    except OSError as exc:
        raise ServiceError(
            f"cannot write service configuration {config_path}: {exc}"
        ) from exc

    was_running = existed and service_state(service_name) == win32service.SERVICE_RUNNING
    if was_running:
        print(f"[sigmatch] stopping the running {service_name!r} service for update...")
        stop_service(service_name)

    try:
        if existed:
            win32serviceutil.ChangeServiceConfig(
                SERVICE_CLASS_STRING,
                service_name,
                startType=start_type,
                displayName=display_name,
                description=SERVICE_DESCRIPTION,
                userName=user_name,
                password=password,
                delayedstart=delayed,
            )
        else:
            win32serviceutil.InstallService(
                SERVICE_CLASS_STRING,
                service_name,
                display_name,
                startType=start_type,
                description=SERVICE_DESCRIPTION,
                userName=user_name,
                password=password,
                delayedstart=delayed,
            )
    except Exception as exc:
        raise ServiceError(
            f"could not {'update' if existed else 'install'} service "
            f"{service_name!r}: {exc}"
        ) from exc

    try:
        write_service_config_path(service_name, config_path)
        write_service_environment(service_name)
    except (OSError, ImportError) as exc:
        raise ServiceError(
            f"service {service_name!r} was installed but its configuration "
            f"could not be registered: {exc}"
        ) from exc
    if not register_event_source(config.event_source):
        print(
            f"[sigmatch] warning: could not register event log source "
            f"{config.event_source!r}; JSONL and desktop alerts still work.",
            file=sys.stderr,
        )
    if not configure_service_recovery(service_name):
        print(
            "[sigmatch] warning: could not configure automatic restart on failure "
            "(the service is installed and will still run).",
            file=sys.stderr,
        )

    startup = str(getattr(args, "startup", "auto") or "auto").casefold()
    if not getattr(args, "no_start", False) and startup != "disabled":
        try:
            start_service(service_name)
        except Exception as exc:
            raise ServiceError(
                f"service {service_name!r} was installed but could not be started: "
                f"{exc}\n"
                f"Check the log at {config.log_file} and the Windows event log, "
                "fix the configuration, then run: "
                f"sigmatch service start --service-name {service_name}"
            ) from exc

    state = service_state_name(service_state(service_name))
    print(f"[sigmatch] service {service_name!r}: {state}")
    print(f"  config: {config_path}")
    print(f"  alerts: {config.json_out or '(disabled)'}")
    print(f"  log:    {config.log_file or '(disabled)'}")
    print(f"  event log source: {config.event_source}")
    if config.notify:
        print(f"  desktop notifications: {config.notify_min_level} and above")
    else:
        print("  desktop notifications: disabled")
    return 0


def uninstall_service(args: Any) -> int:
    _require_windows_service_support()
    _require_admin()

    service_name = str(getattr(args, "service_name", None) or DEFAULT_SERVICE_NAME)
    if not service_exists(service_name):
        print(f"[sigmatch] service {service_name!r} is not installed")
        return 0
    if not is_sigmatch_service(service_name):
        raise ServiceError(
            f"service {service_name!r} is not a sigmatch service; refusing to "
            "remove it. Check --service-name."
        )

    config_path = read_service_config_path(service_name)
    config: ServiceConfig | None = None
    try:
        config = load_service_config(config_path, service_name)
    except ServiceConfigError:
        config = None

    state = service_state(service_name)
    if state != win32service.SERVICE_STOPPED:
        print(f"[sigmatch] stopping service {service_name!r}...")
        stop_service(service_name)

    try:
        win32serviceutil.RemoveService(service_name)
    except Exception as exc:
        raise ServiceError(f"could not remove service {service_name!r}: {exc}") from exc

    event_source = config.event_source if config is not None else default_event_source(service_name)
    remove_event_source(event_source)

    if not getattr(args, "keep_config", False):
        try:
            config_path.unlink()
        except FileNotFoundError:
            pass
        except OSError as exc:
            print(
                f"[sigmatch] warning: could not remove configuration {config_path}: {exc}",
                file=sys.stderr,
            )

    if getattr(args, "remove_data", False):
        data_paths: list[Path] = []
        if config is not None:
            if config.json_out:
                data_paths.append(Path(config.json_out))
            if config.log_file:
                data_paths.append(Path(config.log_file))
        else:
            data_paths.extend(
                [default_alerts_path(service_name), default_log_path(service_name)]
            )
        for path in data_paths:
            try:
                path.unlink()
            except FileNotFoundError:
                pass
            except OSError as exc:
                print(
                    f"[sigmatch] warning: could not remove {path}: {exc}",
                    file=sys.stderr,
                )

    print(f"[sigmatch] service {service_name!r} removed")
    return 0


def status_service(args: Any) -> int:
    _require_windows_service_support()
    service_name = str(getattr(args, "service_name", None) or DEFAULT_SERVICE_NAME)
    state = service_state(service_name)
    if state is None:
        print(f"[sigmatch] service {service_name!r} is not installed")
        return 1
    if not is_sigmatch_service(service_name):
        print(f"[sigmatch] service {service_name!r} is not a sigmatch service")
        return 1
    print(f"Service: {service_name}")
    print(f"State:   {service_state_name(state)}")
    config_path = read_service_config_path(service_name)
    print(f"Config:  {config_path}")
    try:
        config = load_service_config(config_path, service_name)
    except ServiceConfigError as exc:
        print(f"Config error: {exc}")
    else:
        print(f"Alerts:  {config.json_out or '(disabled)'}")
        print(f"Log:     {config.log_file or '(disabled)'}")
        print(f"Event log source: {config.event_source}")
        print(
            "Desktop notifications: "
            + (
                f"{config.notify_min_level} and above"
                if config.notify
                else "disabled"
            )
        )
    return 0


def run_foreground(
    config_path: str | Path | None = None,
    service_name: str = DEFAULT_SERVICE_NAME,
) -> int:
    _require_windows_service_support()
    _require_admin()

    path = Path(config_path) if config_path is not None else read_service_config_path(service_name)
    try:
        config = load_service_config(path, service_name)
    except ServiceConfigError as exc:
        print(f"[sigmatch] {exc}", file=sys.stderr)
        return 2

    logger = setup_logging(config, service_name, foreground=True)
    event_log = EventLogWriter(
        config.event_source,
        enabled=config.event_log,
        logger=logger,
    )
    event_log.ensure_registered()
    stop_event = threading.Event()
    try:
        run_monitor(config, stop_event, logger)
    except KeyboardInterrupt:
        stop_event.set()
        logger.info("Interrupted")
    except Exception:
        logger.exception("sigmatch monitor failed")
        return 1
    return 0


def debug_service(args: Any) -> int:
    service_name = str(getattr(args, "service_name", None) or DEFAULT_SERVICE_NAME)
    explicit = getattr(args, "config", None)
    if explicit and not Path(explicit).is_file():
        print(f"[sigmatch] configuration file not found: {explicit}", file=sys.stderr)
        return 2
    config_path = explicit or read_service_config_path(service_name)
    return run_foreground(config_path, service_name)


def cli_service(args: Any) -> int:
    """Dispatch a parsed ``sigmatch service ...`` command."""

    try:
        _require_windows_service_support()
    except ServiceUnavailable as exc:
        print(f"[sigmatch] {exc}", file=sys.stderr)
        return 2

    action = getattr(args, "service_action", None)
    try:
        if action == "install":
            return install_service(args)
        if action == "uninstall":
            return uninstall_service(args)
        if action == "start":
            start_service(str(getattr(args, "service_name", None) or DEFAULT_SERVICE_NAME))
            print("[sigmatch] service started")
            return 0
        if action == "stop":
            stop_service(str(getattr(args, "service_name", None) or DEFAULT_SERVICE_NAME))
            print("[sigmatch] service stopped")
            return 0
        if action == "restart":
            restart_service(str(getattr(args, "service_name", None) or DEFAULT_SERVICE_NAME))
            print("[sigmatch] service restarted")
            return 0
        if action == "status":
            return status_service(args)
        if action == "debug":
            return debug_service(args)
        raise ServiceError(f"unknown service action: {action!r}")
    except ServiceError as exc:
        print(f"[sigmatch] {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        print(f"[sigmatch] unexpected service error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


def main(argv: Sequence[str] | None = None) -> int:
    """Allow ``python -m sigmatch.service ...`` as a convenience wrapper."""

    from .cli import main as cli_main

    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments and arguments[0].casefold() == "service":
        return cli_main(arguments)
    return cli_main(["service", *arguments])


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
