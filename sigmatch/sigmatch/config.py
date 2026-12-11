"""Service configuration and machine-wide paths.

The service configuration is deliberately JSON-serialisable and independent of
PyQt6, pywin32 and pyetwkit so it can be validated and tested on any platform.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .events import SYSMON_CHANNEL
from .ipc import DEFAULT_PIPE_NAME
from .rules import LEVELS, default_rule_paths, expand_rule_paths

DEFAULT_SERVICE_NAME = "sigmatch"
SERVICE_DISPLAY_NAME = "Kestrel background service"
SERVICE_DESCRIPTION = (
    "Listens to live Sysmon events, matches against sigma rules and sends "
    "alerts to the Kestrel desktop UI, the Windows event log and a JSONL file."
)
SERVICE_CLASS_STRING = "sigmatch.windows_service.SigmatchService"

PYWIN32_HELP = (
    "Install the optional service dependency with:\n"
    "    python -m pip install pywin32\n"
    "or reinstall sigmatch with the service extra:\n"
    '    python -m pip install -e ".[service]"'
)

class ServiceError(RuntimeError):
    """A user-facing service installation or runtime error."""


class ServiceUnavailable(ServiceError):
    """The optional Windows service dependencies are not available."""


class ServiceConfigError(ServiceError):
    """The service configuration file is invalid."""


class ServiceStartupError(ServiceError):
    """The service could not start monitoring."""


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


def default_gui_token_path(service_name: str = DEFAULT_SERVICE_NAME) -> Path:
    """Per-boot shared secret used by the dev-mode GUI handshake."""

    if service_name.casefold() == DEFAULT_SERVICE_NAME.casefold():
        return program_data_dir() / "gui.secret"
    return program_data_dir() / f"gui-{_safe_name(service_name)}.secret"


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
    log_file: str = ""
    log_level: str = "INFO"
    max_events: int | None = None
    channel: str = SYSMON_CHANNEL
    poll_interval: float = 0.001

    # Named-pipe IPC and GUI hardening.
    pipe_name: str = DEFAULT_PIPE_NAME
    pipe_queue_size: int = 2000
    pipe_max_instances: int = 4
    allowed_gui_exe: str = ""
    gui_verify_signature: bool = True
    gui_thumbprint: str = ""
    allow_dev_gui: bool = False
    gui_token_path: str = ""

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

        if "pipe_name" in data:
            value = str(data.get("pipe_name") or "").strip()
            config.pipe_name = value or DEFAULT_PIPE_NAME
        if "pipe_queue_size" in data:
            config.pipe_queue_size = _optional_int(
                data.get("pipe_queue_size"), "pipe_queue_size"
            ) or 2000
        if "pipe_max_instances" in data:
            config.pipe_max_instances = _optional_int(
                data.get("pipe_max_instances"), "pipe_max_instances"
            ) or 4
        if "allowed_gui_exe" in data:
            value = data.get("allowed_gui_exe")
            config.allowed_gui_exe = str(value).strip() if value else ""
        if "gui_verify_signature" in data:
            config.gui_verify_signature = _bool(
                data.get("gui_verify_signature"), config.gui_verify_signature
            )
        if "gui_thumbprint" in data:
            value = data.get("gui_thumbprint")
            config.gui_thumbprint = str(value).strip() if value else ""
        if "allow_dev_gui" in data:
            config.allow_dev_gui = _bool(
                data.get("allow_dev_gui"), config.allow_dev_gui
            )
        if "gui_token_path" in data:
            value = data.get("gui_token_path")
            config.gui_token_path = str(value) if value else ""
        if not config.rules:
            config.rules = [str(path) for path in default_rule_paths()]
        if not config.json_out:
            config.json_out = str(default_alerts_path(name))
        if not config.log_file:
            config.log_file = str(default_log_path(name))
        if not config.event_source:
            config.event_source = default_event_source(name)
        if not config.gui_token_path:
            config.gui_token_path = str(default_gui_token_path(name))

        normalize_config_paths(config, base=base or Path.cwd())
        _validate_config(config)
        return config


def _validate_config(config: ServiceConfig) -> None:
    if config.min_level is not None and config.min_level not in LEVELS:
        raise ServiceConfigError(f"unknown min_level: {config.min_level!r}")
    if not config.rules:
        raise ServiceConfigError("no rule paths are configured")
    if not config.channel:
        raise ServiceConfigError("the Sysmon channel cannot be empty")
    if config.max_events is not None and config.max_events <= 0:
        raise ServiceConfigError("max_events must be greater than zero")
    if config.poll_interval <= 0:
        raise ServiceConfigError("poll_interval must be greater than zero")
    if not config.pipe_name:
        raise ServiceConfigError("the IPC pipe name cannot be empty")
    if config.pipe_queue_size <= 0:
        raise ServiceConfigError("pipe_queue_size must be greater than zero")
    if not 1 <= config.pipe_max_instances <= 254:
        raise ServiceConfigError("pipe_max_instances must be between 1 and 254")
    if config.allowed_gui_exe and not Path(config.allowed_gui_exe).is_absolute():
        raise ServiceConfigError("allowed_gui_exe must be an absolute path")
    if config.gui_thumbprint and not config.gui_verify_signature:
        raise ServiceConfigError(
            "gui_thumbprint cannot be used when gui_verify_signature is disabled"
        )


def normalize_config_paths(
    config: ServiceConfig, *, base: Path | None = None
) -> ServiceConfig:
    config.rules = [_absolute_path(path, base) for path in config.rules]
    if config.json_out:
        config.json_out = _absolute_path(config.json_out, base)
    if config.log_file:
        config.log_file = _absolute_path(config.log_file, base)
    if config.allowed_gui_exe:
        config.allowed_gui_exe = _absolute_path(config.allowed_gui_exe, base)
    if config.gui_token_path:
        config.gui_token_path = _absolute_path(config.gui_token_path, base)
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
        gui_token_path=str(default_gui_token_path(service_name)),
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


def _unmap_network_drive(path: str) -> str:
    r"""Replace a mapped drive letter (e.g. ``Z:``) with its UNC path.

    Drive mappings belong to the interactive logon session, so a service
    running as LocalSystem cannot see them.  ``Path.resolve`` follows the
    mapping to ``\\server\share\...``, which every account can reach.
    """

    if os.name != "nt" or path.startswith("\\\\"):
        return path
    try:
        resolved = str(Path(path).resolve(strict=True))
    except OSError:
        return path
    return resolved if resolved.startswith("\\\\") else path


def _flatten_rule_args(values: Sequence[Sequence[str]] | None) -> list[str]:
    if not values:
        return []
    return [item for group in values for item in group]


def build_service_config(args: Any, service_name: str) -> ServiceConfig:
    """Build and validate a ServiceConfig from parsed install arguments."""

    rules = _flatten_rule_args(getattr(args, "rules", None))
    if not rules:
        rules = [str(path) for path in default_rule_paths()]

    config = ServiceConfig(
        service_name=service_name,
        rules=rules,
        all_rule_sets=bool(getattr(args, "all_rule_sets", False)),
        min_level=getattr(args, "min_level", None),
        statuses=list(getattr(args, "status", None) or []),
        json_out=str(getattr(args, "json_out", None) or default_alerts_path(service_name)),
        event_log=not bool(getattr(args, "no_event_log", False)),
        event_source=default_event_source(service_name),
        log_file=str(getattr(args, "log_file", None) or default_log_path(service_name)),
        log_level=str(getattr(args, "log_level", "INFO") or "INFO").upper(),
        max_events=getattr(args, "max_events", None),
        channel=str(getattr(args, "channel", None) or SYSMON_CHANNEL),
        pipe_name=str(getattr(args, "pipe_name", None) or DEFAULT_PIPE_NAME),
        allowed_gui_exe=str(getattr(args, "allowed_gui_exe", None) or ""),
        gui_verify_signature=not bool(getattr(args, "no_gui_signature_check", False)),
        gui_thumbprint=str(getattr(args, "gui_thumbprint", None) or ""),
        allow_dev_gui=bool(getattr(args, "allow_dev_gui", False)),
        gui_token_path=str(
            getattr(args, "gui_token_path", None)
            or default_gui_token_path(service_name)
        ),
    )
    normalize_config_paths(config, base=Path.cwd())
    config.rules = [_unmap_network_drive(path) for path in config.rules]
    _validate_config(config)

    expanded = expand_rule_paths(config.rules, all_rule_sets=config.all_rule_sets)
    missing = [str(path) for path in expanded if not path.exists()]
    if len(missing) == len(expanded):
        raise ServiceConfigError(
            "none of the configured rule paths exist:\n"
            + "\n".join(f"  - {path}" for path in missing)
        )
    return config
