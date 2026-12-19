"""Standalone Windows service host and installer helper for frozen builds.

This module is the entry point of the packaged ``sigmatch-service.exe`` that
ships with the Kestrel installer.  It does not depend on a system Python
installation: PyInstaller bundles the interpreter, sigmatch, PyYAML, pyetwkit
and pywin32 into a self-contained directory.

Commands
--------
``run-service``
    Called by the Windows Service Control Manager.  It connects to the SCM
    through ``StartServiceCtrlDispatcherW`` and runs the normal
    :func:`sigmatch.windows_service.run_service` loop as LocalSystem.
``install``
    Create or update the ``sigmatch`` service (pointing directly at this
    executable), write ``service.json`` and register the event log source.
``uninstall``
    Stop and delete the service and optionally remove all data directories.
``console``
    Run the monitor in the foreground for diagnostics.

The module is only imported on Windows (the CLI commands that need Windows
APIs fail cleanly elsewhere).
"""

from __future__ import annotations

import argparse
import ctypes
import logging
import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Sequence

from . import __version__
from .config import (
    DEFAULT_SERVICE_NAME,
    SERVICE_DESCRIPTION,
    SERVICE_DISPLAY_NAME,
    ServiceConfig,
    ServiceError,
    _safe_name,
    default_alerts_path,
    default_event_source,
    default_gui_token_path,
    default_log_path,
    load_service_config,
    normalize_config_paths,
    service_config_path,
    write_service_config,
)
from .ipc import DEFAULT_PIPE_NAME
from .sinks import EventLogSink
from .windows_service import (
    configure_service_recovery,
    read_service_config_path,
    run_service,
    setup_logging,
)

if sys.platform == "win32":  # pragma: no cover - Windows only
    import win32service
    import win32serviceutil
    import winreg
else:  # pragma: no cover - keep module importable for lint/tests
    win32service = None  # type: ignore[assignment]
    win32serviceutil = None  # type: ignore[assignment]
    winreg = None  # type: ignore[assignment]


SERVICE_TYPE = 0x00000010  # SERVICE_WIN32_OWN_PROCESS
SERVICE_STOPPED = 1
SERVICE_START_PENDING = 2
SERVICE_STOP_PENDING = 3
SERVICE_RUNNING = 4
SERVICE_ACCEPT_STOP = 0x00000001
SERVICE_ACCEPT_SHUTDOWN = 0x00000004
SERVICE_CONTROL_STOP = 1
SERVICE_CONTROL_INTERROGATE = 4
SERVICE_CONTROL_SHUTDOWN = 5
ERROR_FAILED_SERVICE_CONTROLLER_CONNECT = 1063


def _require_admin() -> None:
    if sys.platform != "win32":
        raise ServiceError("this command is only available on Windows")
    try:
        is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        is_admin = False
    if not is_admin:
        raise ServiceError(
            "administrator rights are required. Run this command from an "
            "elevated prompt."
        )


def _run_hidden(
    args: Sequence[str],
    *,
    timeout: float = 60.0,
    check: bool = False,
) -> subprocess.CompletedProcess[str]:
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    completed = subprocess.run(
        list(args),
        capture_output=True,
        text=True,
        timeout=timeout,
        creationflags=creationflags,
    )
    if check and completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip()
        raise ServiceError(
            f"command failed ({completed.returncode}): {' '.join(args)}"
            + (f"\n{detail}" if detail else "")
        )
    return completed


# ---------------------------------------------------------------------------
# Windows service dispatch (ctypes)
# ---------------------------------------------------------------------------


class _SERVICE_STATUS(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", ctypes.c_uint32),
        ("dwCurrentState", ctypes.c_uint32),
        ("dwControlsAccepted", ctypes.c_uint32),
        ("dwWin32ExitCode", ctypes.c_uint32),
        ("dwServiceSpecificExitCode", ctypes.c_uint32),
        ("dwCheckPoint", ctypes.c_uint32),
        ("dwWaitHint", ctypes.c_uint32),
    ]


class _SERVICE_TABLE_ENTRYW(ctypes.Structure):
    _fields_ = [
        ("lpServiceName", ctypes.c_wchar_p),
        ("lpServiceProc", ctypes.c_void_p),
    ]


_SERVICE_MAIN_FUNCTION = ctypes.WINFUNCTYPE(
    None, ctypes.c_uint32, ctypes.POINTER(ctypes.c_wchar_p)
)
_HANDLER_EX = ctypes.WINFUNCTYPE(
    ctypes.c_uint32,
    ctypes.c_uint32,
    ctypes.c_uint32,
    ctypes.c_void_p,
    ctypes.c_void_p,
)


class _ServiceRuntime:
    """Runs one sigmatch service instance under the SCM."""

    def __init__(self, service_name: str) -> None:
        self.service_name = service_name or DEFAULT_SERVICE_NAME
        self.stop_event = threading.Event()
        self.done = threading.Event()
        self.status_handle: Any = None
        self.current_state = SERVICE_START_PENDING
        self.exit_code = 0
        self._lock = threading.Lock()
        self._handler = _HANDLER_EX(self._handle_control)

    # -- SCM status --------------------------------------------------------

    def _report(
        self,
        state: int,
        *,
        controls: int = 0,
        checkpoint: int = 0,
        wait_hint: int = 0,
        exit_code: int = 0,
        service_specific_exit: int = 0,
    ) -> None:
        if self.status_handle in (None, 0):
            return
        status = _SERVICE_STATUS(
            SERVICE_TYPE,
            state,
            controls,
            0 if exit_code == 0 else 1066,  # ERROR_SERVICE_SPECIFIC_ERROR
            service_specific_exit,
            checkpoint,
            wait_hint,
        )
        with self._lock:
            self.current_state = state
            try:
                advapi32 = ctypes.windll.advapi32
                advapi32.SetServiceStatus.argtypes = [
                    ctypes.c_void_p,
                    ctypes.POINTER(_SERVICE_STATUS),
                ]
                advapi32.SetServiceStatus.restype = ctypes.c_int
                advapi32.SetServiceStatus(
                    ctypes.c_void_p(self.status_handle), ctypes.byref(status)
                )
            except Exception:
                pass

    def _handle_control(
        self, control: int, _event_type: int, _event_data: Any, _context: Any
    ) -> int:
        if control in (SERVICE_CONTROL_STOP, SERVICE_CONTROL_SHUTDOWN):
            self._report(SERVICE_STOP_PENDING, wait_hint=15000)
            self.stop_event.set()
        elif control == SERVICE_CONTROL_INTERROGATE:
            self._report(
                self.current_state,
                controls=(
                    SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
                    if self.current_state == SERVICE_RUNNING
                    else 0
                ),
            )
        return 0

    # -- service main ------------------------------------------------------

    def _worker(self) -> None:
        logger = logging.getLogger("sigmatch.service")
        logger.addHandler(logging.NullHandler())
        try:
            config_path = read_service_config_path(self.service_name)
            config = load_service_config(config_path, self.service_name)
            logger = setup_logging(config, self.service_name)
            logger.info(
                "Starting frozen sigmatch service %s (version %s); config=%s",
                self.service_name,
                __version__,
                config_path,
            )
            event_log = EventLogSink(
                config.event_source, enabled=config.event_log, logger=logger
            )
            event_log.ensure_registered()
            event_log.write(
                f"sigmatch service {self.service_name} started (version {__version__})",
                level="info",
            )
            result = run_service(
                config,
                self.stop_event,
                logger,
                session_name="sigmatch-sysmon-service-" + _safe_name(self.service_name),
                cleanup_session=True,
            )
            if result:
                self.exit_code = result
            logger.info("sigmatch service stopped")
            event_log.write(
                f"sigmatch service {self.service_name} stopped",
                level="info",
            )
        except Exception as exc:
            self.exit_code = 1
            logger.exception("sigmatch service failed")
            try:
                EventLogSink(
                    default_event_source(self.service_name), enabled=True, logger=logger
                ).write(
                    f"sigmatch service {self.service_name} failed: "
                    f"{type(exc).__name__}: {exc}",
                    level="error",
                )
            except Exception:
                pass
        finally:
            self.done.set()

    def service_main(self, _argc: int, _argv: Any) -> None:
        advapi32 = ctypes.windll.advapi32
        advapi32.RegisterServiceCtrlHandlerExW.argtypes = [
            ctypes.c_wchar_p,
            _HANDLER_EX,
            ctypes.c_void_p,
        ]
        advapi32.RegisterServiceCtrlHandlerExW.restype = ctypes.c_void_p
        self.status_handle = advapi32.RegisterServiceCtrlHandlerExW(
            self.service_name, self._handler, None
        )
        if not self.status_handle:
            self.done.set()
            return
        self._report(SERVICE_START_PENDING, checkpoint=1, wait_hint=30000)

        worker = threading.Thread(
            target=self._worker, name="sigmatch-service-main", daemon=False
        )
        worker.start()
        self._report(
            SERVICE_RUNNING,
            controls=SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
        )
        # Wait until either the monitor exits or the SCM requests a stop.
        while not self.done.wait(0.5):
            if self.stop_event.is_set():
                self._report(SERVICE_STOP_PENDING, wait_hint=15000)
        if not self.stop_event.is_set():
            # Keep the final state consistent even if the worker exited early.
            self.stop_event.set()
        worker.join(timeout=20.0)
        self._report(
            SERVICE_STOPPED,
            exit_code=self.exit_code,
            service_specific_exit=self.exit_code,
        )


def run_as_service(service_name: str = DEFAULT_SERVICE_NAME) -> int:
    if sys.platform != "win32":
        print("This command is only available on Windows.", file=sys.stderr)
        return 2

    runtime = _ServiceRuntime(service_name)
    main_callback = _SERVICE_MAIN_FUNCTION(runtime.service_main)
    table = (_SERVICE_TABLE_ENTRYW * 2)()
    name_buffer = ctypes.create_unicode_buffer(service_name)
    table[0].lpServiceName = ctypes.cast(name_buffer, ctypes.c_wchar_p)
    table[0].lpServiceProc = ctypes.cast(main_callback, ctypes.c_void_p)

    advapi32 = ctypes.windll.advapi32
    advapi32.StartServiceCtrlDispatcherW.argtypes = [
        ctypes.POINTER(_SERVICE_TABLE_ENTRYW)
    ]
    advapi32.StartServiceCtrlDispatcherW.restype = ctypes.c_int
    ctypes.set_last_error(0)
    ok = advapi32.StartServiceCtrlDispatcherW(table)
    if ok:
        return 0 if runtime.exit_code == 0 else 1
    error = ctypes.get_last_error()
    if error == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT:
        if sys.stderr is not None:
            print(
                "This executable is meant to be started by the Windows Service "
                "Control Manager (run 'install' first).",
                file=sys.stderr,
            )
    else:
        if sys.stderr is not None:
            print(
                f"StartServiceCtrlDispatcher failed (Windows error {error}).",
                file=sys.stderr,
            )
    return 2


# ---------------------------------------------------------------------------
# Registry / file helpers
# ---------------------------------------------------------------------------


def _service_reg_path(service_name: str, suffix: str = "") -> str:
    path = rf"SYSTEM\CurrentControlSet\Services\{service_name}"
    return f"{path}\\{suffix}" if suffix else path


def _write_config_path(service_name: str, config_path: Path) -> None:
    if winreg is None:
        return
    with winreg.CreateKeyEx(
        winreg.HKEY_LOCAL_MACHINE,
        _service_reg_path(service_name, "Parameters"),
        0,
        winreg.KEY_SET_VALUE,
    ) as key:
        winreg.SetValueEx(key, "ConfigPath", 0, winreg.REG_SZ, str(config_path))


def _remove_stale_python_values(service_name: str) -> None:
    """Remove PythonClass/Environment values left by source installs."""

    if winreg is None:
        return
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            _service_reg_path(service_name),
            0,
            winreg.KEY_SET_VALUE,
        ) as key:
            try:
                winreg.DeleteValue(key, "Environment")
            except FileNotFoundError:
                pass
    except OSError:
        pass
    try:
        winreg.DeleteKey(
            winreg.HKEY_LOCAL_MACHINE,
            _service_reg_path(service_name, "PythonClass"),
        )
    except OSError:
        pass


def _delete_reg_tree(subkey: str) -> None:
    if winreg is None:
        return
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_ALL_ACCESS
        ) as key:
            while True:
                try:
                    child = winreg.EnumKey(key, 0)
                except OSError:
                    break
                _delete_reg_tree(subkey + "\\" + child)
    except OSError:
        pass
    try:
        winreg.DeleteKey(winreg.HKEY_LOCAL_MACHINE, subkey)
    except OSError:
        pass


def _delete_path(path: Path) -> None:
    if path.is_dir():
        for attempt in range(20):
            try:
                shutil.rmtree(path)
                return
            except FileNotFoundError:
                return
            except OSError:
                if attempt == 19:
                    return
                time.sleep(0.25)
    else:
        for attempt in range(20):
            try:
                path.unlink()
                return
            except FileNotFoundError:
                return
            except OSError:
                if attempt == 19:
                    return
                time.sleep(0.25)


def _remove_event_source(source: str) -> None:
    if not source:
        return
    _delete_reg_tree(
        rf"SYSTEM\CurrentControlSet\Services\EventLog\Application\{source}"
    )


def _service_image_path() -> str:
    return str(Path(sys.executable).resolve())


# ---------------------------------------------------------------------------
# SCM helpers
# ---------------------------------------------------------------------------


def service_exists(service_name: str) -> bool:
    try:
        win32serviceutil.QueryServiceStatus(service_name)
        return True
    except Exception as exc:
        code = getattr(exc, "winerror", None) or getattr(exc, "winerror_code", None)
        if code == 1060:
            return False
        # Some pywin32 versions expose the code on the exception args.
        if "1060" in str(exc):
            return False
        return False


def service_state(service_name: str) -> int | None:
    try:
        status = win32serviceutil.QueryServiceStatus(service_name)
        return int(status[1])
    except Exception:
        return None


def _wait_for_state(
    service_name: str, expected: int, timeout: float = 30.0
) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if service_state(service_name) == expected:
            return True
        time.sleep(0.25)
    return service_state(service_name) == expected


def start_service(service_name: str) -> None:
    state = service_state(service_name)
    if state is None:
        raise ServiceError(f"service {service_name!r} is not installed")
    if state == win32service.SERVICE_RUNNING:
        return
    if state in (
        win32service.SERVICE_START_PENDING,
        win32service.SERVICE_CONTINUE_PENDING,
    ):
        if _wait_for_state(service_name, win32service.SERVICE_RUNNING):
            return
        raise ServiceError(f"service {service_name!r} did not start")
    if state in (
        win32service.SERVICE_STOP_PENDING,
        win32service.SERVICE_PAUSE_PENDING,
    ):
        _wait_for_state(service_name, win32service.SERVICE_STOPPED)
    try:
        win32serviceutil.StartService(service_name)
    except Exception as exc:
        raise ServiceError(
            f"could not start service {service_name!r}: {exc}"
        ) from exc
    if not _wait_for_state(service_name, win32service.SERVICE_RUNNING, 30.0):
        raise ServiceError(f"service {service_name!r} did not reach RUNNING")


def stop_service(service_name: str) -> None:
    state = service_state(service_name)
    if state is None:
        return
    if state == win32service.SERVICE_STOPPED:
        return
    if state in (
        win32service.SERVICE_START_PENDING,
        win32service.SERVICE_CONTINUE_PENDING,
    ):
        _wait_for_state(service_name, win32service.SERVICE_RUNNING)
    if state in (
        win32service.SERVICE_STOP_PENDING,
        win32service.SERVICE_PAUSE_PENDING,
    ):
        _wait_for_state(service_name, win32service.SERVICE_STOPPED)
        return
    try:
        win32serviceutil.StopService(service_name)
    except Exception as exc:
        raise ServiceError(
            f"could not stop service {service_name!r}: {exc}"
        ) from exc
    if not _wait_for_state(service_name, win32service.SERVICE_STOPPED, 30.0):
        raise ServiceError(f"service {service_name!r} did not stop")


def _create_or_update_service(
    service_name: str,
    display_name: str,
    *,
    startup: str = "auto",
    dependency: str = "Sysmon64",
) -> None:
    if sys.platform != "win32":
        raise ServiceError("Windows services are only available on Windows")
    executable = _service_image_path()
    command_line = (
        f'"{executable}" run-service --service-name {service_name}'
    )
    start_type = {
        "auto": win32service.SERVICE_AUTO_START,
        "delayed": win32service.SERVICE_AUTO_START,
        "manual": win32service.SERVICE_DEMAND_START,
        "disabled": win32service.SERVICE_DISABLED,
    }.get((startup or "auto").casefold(), win32service.SERVICE_AUTO_START)
    delayed = (startup or "auto").casefold() == "delayed"
    dependencies = (dependency,) if dependency else None

    hscm = win32service.OpenSCManager(
        None, None, win32service.SC_MANAGER_ALL_ACCESS
    )
    try:
        hs = None
        try:
            hs = win32service.OpenService(
                hscm, service_name, win32service.SERVICE_ALL_ACCESS
            )
        except Exception:
            hs = None
        if hs is not None:
            try:
                win32service.ChangeServiceConfig(
                    hs,
                    SERVICE_TYPE,
                    start_type,
                    win32service.SERVICE_ERROR_NORMAL,
                    command_line,
                    None,
                    0,
                    dependencies,
                    "LocalSystem",
                    None,
                    display_name,
                )
                win32service.ChangeServiceConfig2(
                    hs, win32service.SERVICE_CONFIG_DESCRIPTION, SERVICE_DESCRIPTION
                )
                try:
                    win32service.ChangeServiceConfig2(
                        hs,
                        win32service.SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
                        delayed,
                    )
                except Exception:
                    pass
            finally:
                win32service.CloseServiceHandle(hs)
        else:
            hs = win32service.CreateService(
                hscm,
                service_name,
                display_name,
                win32service.SERVICE_ALL_ACCESS,
                SERVICE_TYPE,
                start_type,
                win32service.SERVICE_ERROR_NORMAL,
                command_line,
                None,
                0,
                dependencies,
                "LocalSystem",
                None,
            )
            try:
                win32service.ChangeServiceConfig2(
                    hs, win32service.SERVICE_CONFIG_DESCRIPTION, SERVICE_DESCRIPTION
                )
                try:
                    win32service.ChangeServiceConfig2(
                        hs,
                        win32service.SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
                        delayed,
                    )
                except Exception:
                    pass
            finally:
                win32service.CloseServiceHandle(hs)
    finally:
        win32service.CloseServiceHandle(hscm)


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


def _build_config(args: argparse.Namespace, service_name: str) -> ServiceConfig:
    rules_arg = str(getattr(args, "rules", "") or "").strip()
    if not rules_arg:
        default_rules = Path(sys.executable).resolve().parent.parent / "sigma" / "rules"
        rules_arg = str(default_rules)
    config = ServiceConfig(
        service_name=service_name,
        rules=[rules_arg],
        all_rule_sets=bool(getattr(args, "all_rule_sets", False)),
        min_level=getattr(args, "min_level", None),
        statuses=[],
        json_out=str(
            getattr(args, "json_out", None) or default_alerts_path(service_name)
        ),
        event_log=True,
        event_source=default_event_source(service_name),
        log_file=str(
            getattr(args, "log_file", None) or default_log_path(service_name)
        ),
        log_level="INFO",
        channel="Microsoft-Windows-Sysmon/Operational",
        pipe_name=DEFAULT_PIPE_NAME,
        allowed_gui_exe=str(getattr(args, "allowed_gui_exe", None) or ""),
        gui_verify_signature=not bool(
            getattr(args, "no_gui_signature_check", False)
        ),
        gui_thumbprint=str(getattr(args, "gui_thumbprint", None) or ""),
        allow_dev_gui=bool(getattr(args, "allow_dev_gui", False)),
        gui_token_path=str(default_gui_token_path(service_name)),
    )
    normalize_config_paths(config)
    if config.allowed_gui_exe and not Path(config.allowed_gui_exe).is_file():
        raise ServiceError(
            f"allowed GUI executable does not exist: {config.allowed_gui_exe}"
        )
    if not Path(config.rules[0]).exists():
        raise ServiceError(f"rules path does not exist: {config.rules[0]}")
    if config.gui_thumbprint and not config.gui_verify_signature:
        raise ServiceError(
            "gui_thumbprint cannot be combined with --no-gui-signature-check"
        )
    return config


def cmd_install(args: argparse.Namespace) -> int:
    _require_admin()
    service_name = str(getattr(args, "service_name", None) or DEFAULT_SERVICE_NAME)
    display_name = str(
        getattr(args, "display_name", None)
        or (
            SERVICE_DISPLAY_NAME
            if service_name.casefold() == DEFAULT_SERVICE_NAME.casefold()
            else f"Kestrel background service ({service_name})"
        )
    )
    config = _build_config(args, service_name)
    config_path = Path(
        getattr(args, "config", None) or service_config_path(service_name)
    )
    config_path = config_path.expanduser().resolve()
    write_service_config(config_path, config)

    existed = service_exists(service_name)
    if existed and service_state(service_name) not in (
        win32service.SERVICE_STOPPED,
        None,
    ):
        stop_service(service_name)

    _create_or_update_service(
        service_name,
        display_name,
        startup=str(getattr(args, "startup", "auto") or "auto"),
        dependency=str(getattr(args, "dependency", "Sysmon64") or ""),
    )
    _write_config_path(service_name, config_path)
    _remove_stale_python_values(service_name)
    configure_service_recovery(service_name)

    event_sink = EventLogSink(config.event_source, enabled=True)
    try:
        event_sink.ensure_registered()
    except Exception as exc:
        print(
            f"warning: could not register event log source: {exc}", file=sys.stderr
        )

    if not getattr(args, "no_start", False):
        start_service(service_name)

    print(f"Service {service_name!r} installed")
    print(f"  image:  {_service_image_path()}")
    print(f"  config: {config_path}")
    print(f"  rules:  {config.rules[0]}")
    print(f"  alerts: {config.json_out}")
    print(f"  log:    {config.log_file}")
    if config.allowed_gui_exe:
        print(f"  GUI:    {config.allowed_gui_exe}")
    return 0


def cmd_uninstall(args: argparse.Namespace) -> int:
    _require_admin()
    service_name = str(getattr(args, "service_name", None) or DEFAULT_SERVICE_NAME)
    config_path = service_config_path(service_name)
    try:
        config_path = read_service_config_path(service_name)
    except Exception:
        pass
    try:
        config = load_service_config(config_path, service_name)
    except Exception:
        config = None

    if service_exists(service_name):
        try:
            stop_service(service_name)
        except Exception as exc:
            print(f"warning: {exc}", file=sys.stderr)
        try:
            win32serviceutil.RemoveService(service_name)
        except Exception as exc:
            print(f"warning: could not delete service: {exc}", file=sys.stderr)
            try:
                _run_hidden(["sc.exe", "delete", service_name], check=False)
            except Exception:
                pass
        # Wait for the service key to disappear.
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and service_exists(service_name):
            time.sleep(0.25)

    event_source = (
        config.event_source
        if config is not None
        else default_event_source(service_name)
    )
    _remove_event_source(event_source)

    if getattr(args, "purge_data", False):
        data_paths: set[Path] = {
            Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "sigmatch",
        }
        if config is not None:
            for value in (config.json_out, config.log_file, config.gui_token_path):
                if value:
                    data_paths.add(Path(value))
        system_profile = (
            Path(os.environ.get("WINDIR", r"C:\Windows"))
            / "System32"
            / "config"
            / "systemprofile"
            / "AppData"
            / "Local"
            / "sigmatch"
        )
        data_paths.add(system_profile)
        local_app_data = os.environ.get("LOCALAPPDATA")
        if local_app_data:
            data_paths.add(Path(local_app_data) / "sigmatch")
        # Delete files first, then parent trees (deduplicated by _delete_path).
        for path in sorted(data_paths, key=lambda p: len(p.parts), reverse=True):
            _delete_path(path)
    else:
        try:
            Path(config_path).unlink()
        except FileNotFoundError:
            pass
        except OSError as exc:
            print(f"warning: could not remove {config_path}: {exc}", file=sys.stderr)

    print(f"Service {service_name!r} removed")
    return 0


def cmd_console(args: argparse.Namespace) -> int:
    service_name = str(getattr(args, "service_name", None) or DEFAULT_SERVICE_NAME)
    config_path = Path(
        getattr(args, "config", None) or read_service_config_path(service_name)
    )
    try:
        config = load_service_config(config_path, service_name)
    except Exception as exc:
        print(f"cannot load configuration {config_path}: {exc}", file=sys.stderr)
        return 2
    logger = setup_logging(config, service_name, foreground=True)
    stop_event = threading.Event()
    try:
        return run_service(
            config,
            stop_event,
            logger,
            session_name="sigmatch-sysmon-service-" + _safe_name(service_name),
            cleanup_session=False,
            foreground=True,
        )
    except KeyboardInterrupt:
        stop_event.set()
        return 130


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sigmatch-service",
        description="Standalone Kestrel sigmatch Windows service host.",
    )
    parser.add_argument(
        "--version", action="version", version=f"sigmatch-service {__version__}"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run-service", help="Run under the Service Control Manager.")
    run.add_argument("--service-name", default=DEFAULT_SERVICE_NAME)

    install = sub.add_parser("install", help="Install or update the service.")
    install.add_argument("--service-name", default=DEFAULT_SERVICE_NAME)
    install.add_argument("--display-name", default=None)
    install.add_argument("--startup", choices=["auto", "delayed", "manual", "disabled"], default="auto")
    install.add_argument("--config", default=None)
    install.add_argument("--rules", default=None)
    install.add_argument("--all-rule-sets", action="store_true")
    install.add_argument(
        "--min-level",
        choices=["informational", "low", "medium", "high", "critical"],
        default=None,
    )
    install.add_argument("--json-out", default=None)
    install.add_argument("--log-file", default=None)
    install.add_argument("--allowed-gui-exe", default=None)
    install.add_argument("--gui-thumbprint", default=None)
    install.add_argument("--no-gui-signature-check", action="store_true")
    install.add_argument("--allow-dev-gui", action="store_true")
    install.add_argument("--dependency", default="Sysmon64")
    install.add_argument("--no-start", action="store_true")

    uninstall = sub.add_parser("uninstall", help="Stop and remove the service.")
    uninstall.add_argument("--service-name", default=DEFAULT_SERVICE_NAME)
    uninstall.add_argument(
        "--purge-data",
        action="store_true",
        help="Delete ProgramData, logs, alerts and rule cache directories.",
    )

    console = sub.add_parser("console", help="Run the monitor in the foreground.")
    console.add_argument("--service-name", default=DEFAULT_SERVICE_NAME)
    console.add_argument("--config", default=None)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(sys.argv[1:] if argv is None else argv))
    try:
        if args.command == "run-service":
            return run_as_service(args.service_name)
        if args.command == "install":
            return cmd_install(args)
        if args.command == "uninstall":
            return cmd_uninstall(args)
        if args.command == "console":
            return cmd_console(args)
        parser.error(f"unknown command {args.command!r}")
    except ServiceError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
