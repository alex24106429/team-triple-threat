"""Windows service host, SCM management and the shared runtime loop.

The service owns the only ETW session and the only compiled ``RuleSet`` on the
machine.  It streams events to the desktop GUI over a secured named pipe and
writes durable alerts through the JSONL and Windows event log sinks.
"""

from __future__ import annotations

import ctypes
import logging
import os
import subprocess
import sys
import threading
import time
from collections.abc import Mapping, Sequence
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

from . import __version__
from .config import (
    DEFAULT_SERVICE_NAME,
    SERVICE_CLASS_STRING,
    SERVICE_DESCRIPTION,
    SERVICE_DISPLAY_NAME,
    PYWIN32_HELP,
    ServiceConfig,
    ServiceConfigError,
    ServiceError,
    ServiceStartupError,
    ServiceUnavailable,
    _safe_name,
    build_service_config,
    default_alerts_path,
    default_event_source,
    default_gui_token_path,
    default_log_path,
    load_service_config,
    service_config_path,
    write_service_config,
)
from .ipc import PipeServer
from .llm_settings import LLMSettingsStore
from .monitor import Monitor, MonitorStats
from .rules import LoadResult, RuleSet, expand_rule_paths, load_rules
from .sinks import EventLogSink, JsonlSink
from .sources import EtwSource

try:  # pragma: no cover - exercised only on Windows with pywin32 installed
    import servicemanager
    import win32service
    import win32serviceutil

    _PYWIN32_AVAILABLE = True
    _PYWIN32_IMPORT_ERROR: BaseException | None = None
    _ServiceFramework = win32serviceutil.ServiceFramework
except ImportError as _exc:  # pragma: no cover - non-Windows / optional extra
    _PYWIN32_AVAILABLE = False
    _PYWIN32_IMPORT_ERROR = _exc
    servicemanager = None  # type: ignore[assignment]
    win32service = None  # type: ignore[assignment]
    win32serviceutil = None  # type: ignore[assignment]

    class _ServiceFramework:  # type: ignore[no-redef]
        """Fallback so the module can be imported without pywin32."""

        def __init__(self, args: Sequence[str]) -> None:
            self._args = args


LOGGER_NAME = "sigmatch.service"
LOG_FORMAT = "%(asctime)s %(levelname)-8s %(message)s"
SERVICE_RETRY_INITIAL_DELAY = 2.0
SERVICE_RETRY_MAX_DELAY = 30.0


# ---------------------------------------------------------------------------
# Logging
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


# ---------------------------------------------------------------------------
# Runtime loop
# ---------------------------------------------------------------------------


def _rule_warning_problem(result: LoadResult) -> dict[str, str] | None:
    notes: list[str] = []
    if result.errors:
        notes.append(f"{len(result.errors)} rule file(s) could not be compiled")
    if result.duplicates:
        notes.append(f"{result.duplicates} duplicate rule id(s) were skipped")
    if not notes:
        return None
    details = [
        f"Active rules: {len(result.rules):,}",
        f"Files scanned: {result.files_scanned:,}",
        f"Duplicate rule ids skipped: {result.duplicates:,}",
        "Rule compile errors:",
    ]
    for error in result.errors[:20]:
        details.append(f"  - {error.path}: {error.message}")
    if len(result.errors) > 20:
        details.append(f"  ... and {len(result.errors) - 20} more")
    return {
        "title": "Rules loaded with warnings.",
        "message": (
            f"{len(result.rules):,} Sysmon rules are active, but "
            + "; ".join(notes)
            + ". The matcher will continue with the rules that loaded successfully."
        ),
        "details": "\n".join(details),
    }


def _load_monitor_rules(
    config: ServiceConfig,
    logger: logging.Logger,
    ipc: PipeServer | None = None,
) -> tuple[RuleSet, LoadResult, list[str]]:
    paths = expand_rule_paths(config.rules, all_rule_sets=config.all_rule_sets)
    expanded = [str(path) for path in paths]
    logger.info(
        "Loading Sigma rules from %d path(s): %s",
        len(expanded),
        ", ".join(expanded),
    )

    def on_progress(stage: str, current: int, total: int, path: str) -> None:
        if ipc is not None:
            ipc.publish_progress(stage, current, total, path)

    result = load_rules(
        expanded,
        min_level=config.min_level,
        statuses=config.statuses or None,
        progress=on_progress,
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


def _build_sinks(config: ServiceConfig, logger: logging.Logger) -> list[Any]:
    sinks: list[Any] = []
    if config.json_out:
        sinks.append(JsonlSink(config.json_out, logger=logger))
    event_log = EventLogSink(
        config.event_source,
        enabled=config.event_log,
        logger=logger,
    )
    if event_log.enabled:
        event_log.ensure_registered()
        sinks.append(event_log)
    return sinks


def _publish_error(ipc: PipeServer, problem: Mapping[str, str]) -> None:
    ipc.publish_hello(
        "error",
        rules_count=0,
        files_scanned=0,
        total_events=0,
        total_matches=0,
        error=dict(problem),
    )
    ipc.publish_status("error", error=dict(problem))


def run_service(
    config: ServiceConfig,
    stop_event: threading.Event,
    logger: logging.Logger,
    *,
    session_name: str | None = None,
    cleanup_session: bool = False,
    foreground: bool = False,
) -> int:
    """Run the service loop until stopped, reloading after a GUI retry."""

    retry_event = threading.Event()
    settings_store = LLMSettingsStore(service_name=config.service_name)
    pipe = PipeServer(
        pipe_name=config.pipe_name,
        queue_size=config.pipe_queue_size,
        max_instances=config.pipe_max_instances,
        allowed_gui_exe=config.allowed_gui_exe,
        verify_signature=config.gui_verify_signature,
        thumbprint=config.gui_thumbprint,
        allow_dev_gui=config.allow_dev_gui,
        token_path=config.gui_token_path,
        on_retry=retry_event.set,
        on_settings_get=settings_store.public,
        on_settings_set=settings_store.update,
        logger=logger,
    )
    exit_code = 0
    retry_delay = SERVICE_RETRY_INITIAL_DELAY
    try:
        pipe.start()
        if pipe.bind_error:
            logger.error(pipe.bind_error)
        while not stop_event.is_set():
            retry_event.clear()
            sinks: list[Any] = []
            source: EtwSource | None = None
            monitor: Monitor | None = None
            try:
                pipe.publish_hello(
                    "loading",
                    rules_count=0,
                    files_scanned=0,
                    total_events=0,
                    total_matches=0,
                )
                if cleanup_session and session_name:
                    _stop_etw_session(session_name)
                source = EtwSource(
                    config.channel,
                    stop_event=stop_event,
                    poll_interval=config.poll_interval,
                    session_name=session_name,
                )
                # Start the trace before compiling rules so the ETW consumer
                # buffers events during a cold rule load (no blind spot).
                source.start()
                if stop_event.is_set():
                    break
                ruleset, result, _paths = _load_monitor_rules(
                    config, logger, pipe
                )
                if stop_event.is_set():
                    break
                warning = _rule_warning_problem(result)
                sinks = _build_sinks(config, logger)
                pipe.publish_hello(
                    "running",
                    rules_count=len(ruleset),
                    files_scanned=result.files_scanned,
                    total_events=0,
                    total_matches=0,
                    warning=warning,
                )
                logger.info(
                    "Monitoring %s; json=%s event_log=%s",
                    config.channel,
                    config.json_out or "disabled",
                    "yes" if config.event_log else "no",
                )
                monitor = Monitor(
                    source,
                    ruleset,
                    sinks,
                    ipc=pipe,
                    stop_event=stop_event,
                    logger=logger,
                    max_events=config.max_events,
                )
                stats: MonitorStats = monitor.run()
                if stats.events:
                    retry_delay = SERVICE_RETRY_INITIAL_DELAY
                if stop_event.is_set():
                    break
                problem = {
                    "title": "The live Sysmon event feed stopped.",
                    "message": (
                        "sigmatch stopped receiving Sysmon events. Check that "
                        "Sysmon is running and click Retry."
                    ),
                    "details": f"Processed {stats.events} events.",
                }
                _publish_error(pipe, problem)
                if foreground:
                    exit_code = 1
                    break
            except Exception as exc:
                logger.exception("sigmatch monitoring failed")
                problem = {
                    "title": "sigmatch could not start monitoring.",
                    "message": (
                        "The service could not load the Sigma rules or start the "
                        "Sysmon ETW session. Check the service log and click Retry."
                    ),
                    "details": f"{type(exc).__name__}: {exc}",
                }
                _publish_error(pipe, problem)
                if foreground:
                    exit_code = 1
                    break
            finally:
                for sink in sinks:
                    try:
                        sink.close()
                    except Exception:
                        logger.exception("cannot close alert sink %r", sink)
                if source is not None:
                    try:
                        # Monitor.run normally closes the source; EtwSource.close
                        # is idempotent, and this covers failures before run().
                        source.close()
                    except Exception:
                        logger.exception("cannot close the event source")

            if foreground or stop_event.is_set():
                break
            logger.info(
                "Waiting up to %.0fs for the GUI retry; the service will "
                "retry automatically after that",
                retry_delay,
            )
            retry_requested = False
            deadline = time.monotonic() + retry_delay
            while not stop_event.is_set():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                if retry_event.wait(min(0.5, remaining)):
                    retry_requested = True
                    break
            if stop_event.is_set():
                break
            if retry_requested:
                logger.info("Retry requested by the GUI")
                retry_delay = SERVICE_RETRY_INITIAL_DELAY
            else:
                logger.info("Auto-retrying after %.0fs", retry_delay)
                retry_delay = min(
                    retry_delay * 2.0, SERVICE_RETRY_MAX_DELAY
                )
    finally:
        pipe.close()
    return exit_code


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
            event_log = EventLogSink(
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
            run_service(
                config,
                self._stop_event,
                self._logger,
                session_name="sigmatch-sysmon-service-" + _safe_name(self._service_name),
                cleanup_session=True,
            )
            self._logger.info("sigmatch service stopped")
            event_log.write(
                f"sigmatch service {self._service_name} stopped",
                level="info",
            )
        except Exception as exc:
            self._logger.exception("sigmatch service failed")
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
    """Make the current sigmatch package importable by pythonservice.exe."""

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


def register_event_source(source: str) -> bool:
    return EventLogSink(source, enabled=True).ensure_registered()


def remove_event_source(source: str) -> None:
    if sys.platform != "win32" or not source:
        return
    try:
        import win32evtlogutil

        win32evtlogutil.RemoveSourceFromRegistry(source)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# CLI actions
# ---------------------------------------------------------------------------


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
        os.path.expandvars(
            str(getattr(args, "config", None) or service_config_path(service_name))
        )
    ).expanduser()
    config_path = Path(os.path.abspath(str(config_path)))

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
            f"{config.event_source!r}; JSONL alerts still work.",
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
    print(f"  pipe:   {config.pipe_name}")
    if config.allowed_gui_exe:
        print(f"  GUI:    {config.allowed_gui_exe} (signature checked: {config.gui_verify_signature})")
    elif config.allow_dev_gui:
        print(f"  GUI:    dev handshake enabled ({config.gui_token_path})")
    else:
        print(
            "  GUI:    disabled (set --allowed-gui-exe or --allow-dev-gui "
            "before the desktop UI can connect)",
            file=sys.stderr,
        )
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
            if config.gui_token_path:
                data_paths.append(Path(config.gui_token_path))
        else:
            data_paths.extend(
                [
                    default_alerts_path(service_name),
                    default_log_path(service_name),
                    default_gui_token_path(service_name),
                ]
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
        print(f"Pipe:    {config.pipe_name}")
        if config.allowed_gui_exe:
            print(f"GUI:     {config.allowed_gui_exe}")
        elif config.allow_dev_gui:
            print(f"GUI:     dev handshake ({config.gui_token_path})")
        else:
            print("GUI:     disabled")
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

    # A foreground run is a development/debugging mode: permit the per-start
    # token handshake so the GUI can connect without a signed Program Files
    # binary.  Installed services still require an explicit policy.
    if not config.allowed_gui_exe and not config.allow_dev_gui:
        # Development default only: never overwrite an explicit hardened
        # allowed_gui_exe policy from service.json.
        config.allow_dev_gui = True
        # The GUI defaults to %ProgramData%\sigmatch\gui.secret; use the same
        # path for foreground/debug instances so no extra flag is needed.
        config.gui_token_path = str(default_gui_token_path())
    logger = setup_logging(config, service_name, foreground=True)
    stop_event = threading.Event()
    try:
        return run_service(
            config,
            stop_event,
            logger,
            foreground=True,
        )
    except KeyboardInterrupt:
        stop_event.set()
        logger.info("Interrupted")
        return 130
    except Exception:
        logger.exception("sigmatch monitor failed")
        return 1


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
    """Allow ``python -m sigmatch.windows_service ...`` as a convenience wrapper."""

    from .cli import main as cli_main

    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments and arguments[0].casefold() == "service":
        return cli_main(arguments)
    return cli_main(["service", *arguments])


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
