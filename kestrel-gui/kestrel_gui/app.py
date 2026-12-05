"""Application startup, elevation and the single-instance tray loop."""

from __future__ import annotations

import argparse
import ctypes
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Sequence

from PyQt6.QtCore import QCoreApplication, QObject, pyqtSignal
from PyQt6.QtNetwork import QLocalServer, QLocalSocket
from PyQt6.QtWidgets import QApplication

from . import __version__
from .client import DEFAULT_PIPE_NAME, PipeClient
from .window import KestrelWindow, choose_style_name, load_application_icon

INSTANCE_SERVER_NAME = "sigmatch-kestrel-ipc"
APP_USER_MODEL_ID = "sigmatch.kestrel"


def is_admin() -> bool:
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def is_elevated() -> bool:
    """Return the token's TokenElevation value (not just group membership)."""

    if sys.platform != "win32":
        return False
    try:
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        advapi32.OpenProcessToken.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.HANDLE),
        ]
        advapi32.OpenProcessToken.restype = wintypes.BOOL
        advapi32.GetTokenInformation.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.GetTokenInformation.restype = wintypes.BOOL

        class _TokenElevation(ctypes.Structure):
            _fields_ = [("TokenIsElevated", wintypes.DWORD)]

        token = wintypes.HANDLE()
        if not advapi32.OpenProcessToken(
            kernel32.GetCurrentProcess(), 0x0008, ctypes.byref(token)
        ):
            return False
        try:
            value = _TokenElevation()
            size = wintypes.DWORD()
            if not advapi32.GetTokenInformation(
                token,
                20,  # TokenElevation
                ctypes.byref(value),
                ctypes.sizeof(value),
                ctypes.byref(size),
            ):
                return False
            return bool(value.TokenIsElevated)
        finally:
            kernel32.CloseHandle(token)
    except Exception:
        return False


def _elevation_command(argv: Sequence[str]) -> tuple[str, str, str]:
    """Return (executable, parameter string, working directory)."""

    cwd = os.getcwd()
    extra = [*argv, "--elevation-attempted"]
    if getattr(sys, "frozen", False):
        return sys.executable, subprocess.list2cmdline(extra), cwd

    launcher = Path(__file__).resolve().parent.parent / "kestrel-gui.py"
    if launcher.is_file():
        return (
            sys.executable,
            subprocess.list2cmdline([str(launcher), *extra]),
            cwd,
        )
    return (
        sys.executable,
        subprocess.list2cmdline(["-m", "kestrel_gui", *extra]),
        cwd,
    )


def _shell_execute_runas(
    executable: str, parameters: str, cwd: str
) -> tuple[int, int]:
    """Start *executable* elevated and return (ShellExecute result, last error)."""

    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    shell32.ShellExecuteW.restype = ctypes.c_void_p
    ctypes.set_last_error(0)
    result = shell32.ShellExecuteW(
        None,
        "runas",
        executable,
        parameters,
        cwd,
        1,  # SW_SHOWNORMAL
    )
    return int(result or 0), ctypes.get_last_error()


def _native_message(text: str, *, title: str = "Kestrel", error: bool = True) -> None:
    icon = 0x10 if error else 0x40  # MB_ICONERROR / MB_ICONINFORMATION
    flags = icon | 0x00040000 | 0x00010000  # MB_TOPMOST | MB_SETFOREGROUND
    try:
        ctypes.windll.user32.MessageBoxW(None, text, title, flags)
    except Exception:
        if sys.stderr is not None:
            print(f"{title}: {text}", file=sys.stderr)


def _elevate_self(argv: Sequence[str]) -> bool:
    executable, parameters, cwd = _elevation_command(argv)
    try:
        result, winerror = _shell_execute_runas(executable, parameters, cwd)
    except Exception as exc:
        _native_message(
            "Kestrel could not request administrator rights.\n\n"
            "Start it from an elevated Command Prompt instead. "
            f"Windows reported: {type(exc).__name__}: {exc}"
        )
        return False

    if result > 32:
        return True

    if result == 1223 or winerror == 1223:
        reason = "The elevation request was cancelled."
    elif result == 5 or winerror == 5:
        reason = "Windows denied the elevation request."
    elif result in {2, 3} or winerror in {2, 3}:
        reason = "The Python executable or launcher could not be found."
    else:
        reason = f"Windows returned ShellExecute error {result} (system error {winerror})."
    _native_message(
        "Kestrel must run as administrator to connect to the sigmatch service, "
        "but it could not start an elevated copy.\n\n"
        f"{reason}\n\n"
        "Launch Kestrel from an elevated Command Prompt, or try again and "
        "choose Yes in the User Account Control prompt."
    )
    return False


class SingleInstance(QObject):
    """Per-user local-server guard that tells the existing Kestrel to show."""

    show_requested = pyqtSignal()

    def __init__(
        self,
        name: str = INSTANCE_SERVER_NAME,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self.name = name
        self._server = QLocalServer(self)
        self._server.newConnection.connect(self._accept_connections)
        self._show_callback = None

    def set_show_callback(self, callback) -> None:
        self._show_callback = callback

    def acquire(self) -> bool:
        """Return True when this process owns the single-instance server."""

        probe = QLocalSocket()
        probe.connectToServer(self.name)
        if probe.waitForConnected(150):
            probe.disconnectFromServer()
            return False
        # The probe failed.  Remove a stale socket (relevant on Unix) and try
        # to become the primary instance.  On Windows the named pipe is
        # destroyed automatically when its process exits, so never remove a
        # live server there.
        if sys.platform != "win32":
            QLocalServer.removeServer(self.name)
        return self._server.listen(self.name)

    def notify_existing(self) -> bool:
        socket = QLocalSocket()
        socket.connectToServer(self.name)
        if not socket.waitForConnected(1500):
            return False
        socket.write(b"show\n")
        socket.flush()
        # On Windows a local socket may report waitForBytesWritten() == False
        # while the bytes are still queued.  Pump events briefly so the "show"
        # command reaches the primary instance before this process exits.
        deadline = time.monotonic() + 1.5
        while socket.bytesToWrite() > 0 and time.monotonic() < deadline:
            QCoreApplication.processEvents()
            time.sleep(0.01)
        socket.flush()
        socket.disconnectFromServer()
        return True

    def _accept_connections(self) -> None:
        while self._server.hasPendingConnections():
            connection = self._server.nextPendingConnection()
            if connection is None:
                continue
            connection.readyRead.connect(
                lambda conn=connection: self._read_connection(conn)
            )
            connection.disconnected.connect(connection.deleteLater)
            if connection.bytesAvailable():
                self._read_connection(connection)

    def _read_connection(self, connection: QLocalSocket) -> None:
        data = bytes(connection.readAll())
        if not data:
            return
        if b"show" in data.lower():
            self.show_requested.emit()
            if self._show_callback is not None:
                try:
                    self._show_callback()
                except Exception:
                    pass
        connection.disconnectFromServer()


def build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kestrel-gui",
        description="Kestrel — high and critical Sysmon alerts.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"Kestrel {__version__}",
    )
    parser.add_argument(
        "--pipe-name",
        default=DEFAULT_PIPE_NAME,
        metavar="NAME",
        help=f"Named-pipe path (default: {DEFAULT_PIPE_NAME}).",
    )
    parser.add_argument(
        "--gui-token-file",
        default=None,
        metavar="PATH",
        help=(
            "Dev-mode handshake token file "
            "(default: %%ProgramData%%\\sigmatch\\gui.secret)."
        ),
    )
    parser.add_argument(
        "--allow-elevated-server",
        action="store_true",
        help=(
            "Accept an elevated administrator as the pipe server. Use this for "
            "development with 'python -m sigmatch run'; an installed service "
            "runs as SYSTEM and is verified by default."
        ),
    )
    parser.add_argument(
        "--server-account",
        default="S-1-5-18",
        metavar="SID",
        help=(
            "Expected pipe-server account SID (default: S-1-5-18, "
            "NT AUTHORITY\\SYSTEM)."
        ),
    )
    parser.add_argument(
        "--start-minimized",
        action="store_true",
        help=(
            "Start in the system tray without showing the Kestrel window. "
            "Useful for Windows Startup / Run-key registrations."
        ),
    )
    parser.add_argument(
        "--elevation-attempted",
        action="store_true",
        help=argparse.SUPPRESS,
    )
    return parser


def _set_app_user_model_id() -> None:
    if sys.platform != "win32":
        return
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(
            APP_USER_MODEL_ID
        )
    except Exception:
        pass


def main(argv: Sequence[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    args = build_argument_parser().parse_args(argv)

    # Strict: never create a window or attempt a pipe connection without an
    # elevated token.  UAC is attempted once; a cancelled prompt exits.
    if sys.platform == "win32" and not (is_admin() and is_elevated()):
        if args.elevation_attempted:
            _native_message(
                "Kestrel is still not running with administrator rights. "
                "The sigmatch service pipe only accepts elevated clients.\n\n"
                "Close this message, then start Kestrel again from an elevated "
                "Command Prompt, or accept the User Account Control prompt."
            )
            return 4
        if _elevate_self(argv):
            return 0
        return 3

    _set_app_user_model_id()

    app = QApplication([sys.argv[0] if sys.argv else "kestrel-gui"])
    app.setQuitOnLastWindowClosed(False)
    app_icon = load_application_icon()
    if not app_icon.isNull():
        app.setWindowIcon(app_icon)
    app.setApplicationName("Kestrel")
    app.setApplicationDisplayName("Kestrel")
    app.setApplicationVersion(__version__)
    app.setOrganizationName("sigmatch")
    style_name = choose_style_name()
    if style_name is not None:
        app.setStyle(style_name)

    instance = SingleInstance(parent=app)
    if not instance.acquire():
        instance.notify_existing()
        return 0

    client = PipeClient(
        args.pipe_name,
        token_path=args.gui_token_file,
        allow_elevated_server=args.allow_elevated_server,
        expected_account=args.server_account,
    )
    window = KestrelWindow(client)
    instance.show_requested.connect(window.show_window)
    if not args.start_minimized:
        window.show_window()
    return app.exec()


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
