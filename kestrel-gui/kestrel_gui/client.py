"""Named-pipe client used by Kestrel GUI.

Kestrel GUI deliberately depends only on PyQt6 and the standard library.  It opens
``\\\\.\\pipe\\sigmatch``, verifies that the server process is SYSTEM (or an
elevated administrator in development), sends the dev handshake token when one
is configured, and then streams newline-delimited JSON messages.  It never
imports the sigmatch engine, PyYAML, pyetwkit or pywin32.
"""

from __future__ import annotations

import ctypes
import json
import os
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable

from PyQt6.QtCore import QObject, pyqtSignal

DEFAULT_PIPE_NAME = r"\\.\pipe\sigmatch"
ERROR_PIPE_BUSY = 231
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
OPEN_EXISTING = 3
SECURITY_SQOS_PRESENT = 0x00100000
SECURITY_IDENTIFICATION = 0x00010000
_CLIENT_OPEN_FLAGS = SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
TOKEN_QUERY = 0x0008
TOKEN_USER = 1
TOKEN_GROUPS = 2
TOKEN_ELEVATION = 20
TOKEN_INTEGRITY_LEVEL = 25
SECURITY_MANDATORY_HIGH_RID = 0x00003000
THREAD_TERMINATE = 0x0001
SE_GROUP_ENABLED = 0x00000004
SE_GROUP_USE_FOR_DENY_ONLY = 0x00000010


class _MessageBuffer:
    def __init__(self) -> None:
        self._buffer = bytearray()

    def feed(self, data: bytes) -> list[dict[str, Any]]:
        self._buffer.extend(data)
        messages: list[dict[str, Any]] = []
        while True:
            index = self._buffer.find(b"\n")
            if index < 0:
                break
            line = bytes(self._buffer[:index])
            del self._buffer[: index + 1]
            if not line.strip():
                continue
            try:
                payload = json.loads(line.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                continue
            if isinstance(payload, dict):
                messages.append(payload)
        return messages


_API: dict[str, Any] | None = None


def _api() -> dict[str, Any]:
    global _API
    if _API is not None:
        return _API
    if sys.platform != "win32":
        raise OSError("Kestrel requires Windows named pipes")
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.PeekNamedPipe.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD),
    ]
    kernel32.PeekNamedPipe.restype = wintypes.BOOL
    kernel32.ReadFile.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    kernel32.ReadFile.restype = wintypes.BOOL
    kernel32.WriteFile.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    kernel32.WriteFile.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.CancelSynchronousIo.argtypes = [wintypes.HANDLE]
    kernel32.CancelSynchronousIo.restype = wintypes.BOOL
    kernel32.GetCurrentThreadId.restype = wintypes.DWORD
    kernel32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenThread.restype = wintypes.HANDLE
    kernel32.WaitNamedPipeW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD]
    kernel32.WaitNamedPipeW.restype = wintypes.BOOL
    kernel32.GetNamedPipeServerProcessId.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(wintypes.ULONG),
    ]
    kernel32.GetNamedPipeServerProcessId.restype = wintypes.BOOL
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    ]
    kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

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
    advapi32.ConvertSidToStringSidW.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.LPWSTR),
    ]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    advapi32.GetSidSubAuthorityCount.argtypes = [ctypes.c_void_p]
    advapi32.GetSidSubAuthorityCount.restype = ctypes.POINTER(ctypes.c_ubyte)
    advapi32.GetSidSubAuthority.argtypes = [ctypes.c_void_p, wintypes.DWORD]
    advapi32.GetSidSubAuthority.restype = ctypes.POINTER(wintypes.DWORD)

    _API = {
        "kernel32": kernel32,
        "advapi32": advapi32,
        "wintypes": wintypes,
    }
    return _API


class _NamedPipeStream:
    def __init__(self, handle: Any) -> None:
        self.handle = handle
        self._closed = False

    def read(self, size: int = 65536) -> bytes:
        api = _api()
        wintypes = api["wintypes"]
        kernel32 = api["kernel32"]
        buffer = ctypes.create_string_buffer(size)
        # Peek first: this keeps a synchronous ReadFile from being pending while
        # the GUI sends a retry message on the same duplex handle.
        while not self._closed:
            available = wintypes.DWORD()
            if not kernel32.PeekNamedPipe(
                self.handle, None, 0, None, ctypes.byref(available), None
            ):
                raise OSError(
                    "named-pipe read failed "
                    f"(Windows error {ctypes.get_last_error()})"
                )
            if available.value:
                read = wintypes.DWORD()
                if not kernel32.ReadFile(
                    self.handle, buffer, size, ctypes.byref(read), None
                ):
                    raise OSError(
                        "named-pipe read failed "
                        f"(Windows error {ctypes.get_last_error()})"
                    )
                return buffer.raw[: read.value]
            time.sleep(0.02)
        return b""

    def write(self, data: bytes) -> None:
        api = _api()
        wintypes = api["wintypes"]
        offset = 0
        while offset < len(data):
            chunk = data[offset:]
            written = wintypes.DWORD()
            if not api["kernel32"].WriteFile(
                self.handle,
                chunk,
                len(chunk),
                ctypes.byref(written),
                None,
            ):
                raise OSError(
                    f"named-pipe write failed (Windows error {ctypes.get_last_error()})"
                )
            if written.value <= 0:
                raise OSError("named-pipe write returned zero bytes")
            offset += written.value

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            _api()["kernel32"].CloseHandle(self.handle)
        except Exception:
            pass


def _open_named_pipe(pipe_name: str) -> _NamedPipeStream:
    api = _api()
    kernel32 = api["kernel32"]
    ctypes.set_last_error(0)
    handle = kernel32.CreateFileW(
        pipe_name,
        GENERIC_READ | GENERIC_WRITE,
        0,
        None,
        OPEN_EXISTING,
        _CLIENT_OPEN_FLAGS,
        None,
    )
    if handle in (None, 0, INVALID_HANDLE_VALUE):
        error = ctypes.get_last_error()
        if error == ERROR_PIPE_BUSY:
            kernel32.WaitNamedPipeW(pipe_name, 5000)
            handle = kernel32.CreateFileW(
                pipe_name,
                GENERIC_READ | GENERIC_WRITE,
                0,
                None,
                OPEN_EXISTING,
                _CLIENT_OPEN_FLAGS,
                None,
            )
            if handle in (None, 0, INVALID_HANDLE_VALUE):
                error = ctypes.get_last_error()
            else:
                return _NamedPipeStream(handle)
        raise OSError(
            f"cannot connect to {pipe_name!r} (Windows error {error})"
        )
    return _NamedPipeStream(handle)


def _sid_to_string(sid: Any) -> str:
    api = _api()
    wintypes = api["wintypes"]
    string = wintypes.LPWSTR()
    if not api["advapi32"].ConvertSidToStringSidW(sid, ctypes.byref(string)):
        return ""
    try:
        return str(string.value or "")
    finally:
        api["kernel32"].LocalFree(ctypes.cast(string, ctypes.c_void_p))


def _token_info(token: Any) -> tuple[str, bool, bool, int]:
    api = _api()
    wintypes = api["wintypes"]
    advapi32 = api["advapi32"]

    class SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]

    class _TokenUser(ctypes.Structure):
        _fields_ = [("User", SID_AND_ATTRIBUTES)]

    class _TokenElevation(ctypes.Structure):
        _fields_ = [("TokenIsElevated", wintypes.DWORD)]

    class TOKEN_MANDATORY_LABEL(ctypes.Structure):
        _fields_ = [("Label", SID_AND_ATTRIBUTES)]

    def get_token(class_id: int, structure_type: Any) -> tuple[Any, Any] | None:
        size = wintypes.DWORD()
        advapi32.GetTokenInformation(
            token, class_id, None, 0, ctypes.byref(size)
        )
        if size.value == 0:
            return None
        buffer = ctypes.create_string_buffer(size.value)
        if not advapi32.GetTokenInformation(
            token, class_id, buffer, size.value, ctypes.byref(size)
        ):
            return None
        return buffer, ctypes.cast(buffer, ctypes.POINTER(structure_type)).contents

    user_result = get_token(TOKEN_USER, _TokenUser)
    sid = (
        _sid_to_string(user_result[1].User.Sid)
        if user_result is not None
        else ""
    )

    elevation_result = get_token(TOKEN_ELEVATION, _TokenElevation)
    elevated = (
        bool(elevation_result[1].TokenIsElevated)
        if elevation_result is not None
        else False
    )

    integrity = 0
    label_result = get_token(TOKEN_INTEGRITY_LEVEL, TOKEN_MANDATORY_LABEL)
    if label_result is not None:
        label = label_result[1]
        count_ptr = advapi32.GetSidSubAuthorityCount(label.Label.Sid)
        if count_ptr:
            count = int(count_ptr[0])
            if count > 0:
                rid = advapi32.GetSidSubAuthority(label.Label.Sid, count - 1)
                if rid:
                    integrity = int(rid[0])

    class _SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]

    class _TOKEN_GROUPS(ctypes.Structure):
        _fields_ = [
            ("GroupCount", wintypes.DWORD),
            ("Groups", _SID_AND_ATTRIBUTES * 1),
        ]

    size = wintypes.DWORD()
    advapi32.GetTokenInformation(token, TOKEN_GROUPS, None, 0, ctypes.byref(size))
    admin = False
    if size.value:
        groups_buffer = ctypes.create_string_buffer(size.value)
        if advapi32.GetTokenInformation(
            token, TOKEN_GROUPS, groups_buffer, size.value, ctypes.byref(size)
        ):
            groups = ctypes.cast(
                groups_buffer, ctypes.POINTER(_TOKEN_GROUPS)
            ).contents
            array_type = _SID_AND_ATTRIBUTES * int(groups.GroupCount)
            entries = ctypes.cast(
                ctypes.addressof(groups) + _TOKEN_GROUPS.Groups.offset,
                ctypes.POINTER(array_type),
            ).contents
            admin = any(
                _sid_to_string(entry.Sid) == "S-1-5-32-544"
                and (entry.Attributes & SE_GROUP_ENABLED)
                and not (entry.Attributes & SE_GROUP_USE_FOR_DENY_ONLY)
                for entry in entries
            )
    return sid, elevated, admin, integrity


def _verify_server(
    handle: Any,
    *,
    allow_elevated_admin: bool = False,
    expected_account: str = "S-1-5-18",
) -> str:
    """Verify the process that owns the other end of the pipe."""

    api = _api()
    wintypes = api["wintypes"]
    kernel32 = api["kernel32"]
    process_id = wintypes.ULONG()
    if not kernel32.GetNamedPipeServerProcessId(
        handle, ctypes.byref(process_id)
    ):
        raise OSError("cannot identify the named-pipe server process")
    pid = int(process_id.value)
    process = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not process:
        raise OSError(f"cannot open the named-pipe server process {pid}")
    try:
        token = wintypes.HANDLE()
        if not api["advapi32"].OpenProcessToken(
            process, TOKEN_QUERY, ctypes.byref(token)
        ):
            raise OSError(f"cannot open the token for server process {pid}")
        try:
            sid, elevated, admin, integrity = _token_info(token)
        finally:
            kernel32.CloseHandle(token)
    finally:
        kernel32.CloseHandle(process)

    if sid == expected_account:
        return sid
    if allow_elevated_admin and elevated and admin and integrity >= SECURITY_MANDATORY_HIGH_RID:
        return sid
    raise OSError(
        f"the named-pipe server (pid {pid}, account {sid}) is not the sigmatch "
        "service account; refusing to trust it"
    )


class PipeClient(QObject):
    """Reconnecting named-pipe client running on a background Python thread."""

    message = pyqtSignal(object)
    connection_changed = pyqtSignal(bool)
    error = pyqtSignal(str)

    def __init__(
        self,
        pipe_name: str = DEFAULT_PIPE_NAME,
        *,
        token_path: str | Path | None = None,
        allow_elevated_server: bool = False,
        verify_server: bool = True,
        expected_account: str = "S-1-5-18",
        connector: Callable[[str], Any] | None = None,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self.pipe_name = pipe_name or DEFAULT_PIPE_NAME
        self.token_path = Path(token_path) if token_path else None
        self.allow_elevated_server = bool(allow_elevated_server)
        self.expected_account = expected_account or "S-1-5-18"
        self.verify_server = bool(verify_server) and connector is None
        self._connector = connector or _open_named_pipe
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._stream: Any = None
        self._send_lock = threading.Lock()
        self._connected = False
        self._wake = threading.Event()
        self._native_thread_handle: Any = None
        self._native_thread_lock = threading.Lock()

    @property
    def connected(self) -> bool:
        return self._connected

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            # Interrupt the reconnect backoff so a Retry click reconnects now.
            self._wake.set()
            return
        self._stop.clear()
        self._wake.clear()
        self._thread = threading.Thread(
            target=self._run,
            name="kestrel-gui-client",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()
        self._cancel_reader_io()
        stream, self._stream = self._stream, None
        if stream is not None:
            try:
                stream.close()
            except Exception:
                pass
        thread = self._thread
        self._thread = None
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=3.0)

    def retry(self) -> bool:
        sent = self._send({"type": "retry"})
        if not sent:
            self._wake.set()
        return sent

    def request_settings(self, request_id: str | None = None) -> str | None:
        """Ask the service for its non-secret LLM settings snapshot."""

        rid = str(request_id) if request_id else uuid.uuid4().hex
        if not self._send({"type": "settings_get", "request_id": rid}):
            return None
        return rid

    def save_settings(
        self,
        *,
        base_url: str,
        model: str,
        api_key: str | None = None,
        clear_api_key: bool = False,
        request_id: str | None = None,
    ) -> str | None:
        """Send LLM settings to the service.

        The API key is only included when the user entered a replacement; an
        empty value leaves the service-stored key untouched.  The service never
        sends the stored key back over the pipe.
        """

        rid = str(request_id) if request_id else uuid.uuid4().hex
        settings: dict[str, Any] = {
            "base_url": str(base_url),
            "model": str(model),
        }
        if clear_api_key:
            settings["clear_api_key"] = True
        elif api_key:
            settings["api_key"] = str(api_key)
        if not self._send(
            {"type": "settings_set", "request_id": rid, "settings": settings}
        ):
            return None
        return rid

    # Descriptive aliases used by callers/tests.
    send_settings_get = request_settings
    send_settings_set = save_settings

    def _send(self, message: dict[str, Any]) -> bool:
        data = (
            json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode(
                "utf-8"
            )
            + b"\n"
        )
        with self._send_lock:
            stream = self._stream
            if stream is None:
                return False
            try:
                stream.write(data)
                return True
            except Exception as exc:
                self.error.emit(f"cannot send to the sigmatch service: {exc}")
                return False

    def _token(self) -> str:
        override = os.environ.get("SIGMATCH_GUI_TOKEN")
        if override:
            return override.strip()
        path = self.token_path
        if path is None:
            path = Path(
                os.environ.get("SIGMATCH_GUI_TOKEN_FILE")
                or Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData"))
                / "sigmatch"
                / "gui.secret"
            )
        try:
            path = Path(os.path.expandvars(str(path))).expanduser()
            return path.read_text(encoding="ascii").strip()
        except OSError:
            return ""

    def _register_reader_thread(self) -> None:
        if self._stop.is_set():
            return
        if sys.platform != "win32" or self._connector is not _open_named_pipe:
            return
        try:
            api = _api()
            thread_id = api["kernel32"].GetCurrentThreadId()
            handle = api["kernel32"].OpenThread(THREAD_TERMINATE, False, thread_id)
            if handle:
                with self._native_thread_lock:
                    self._native_thread_handle = handle
        except Exception:
            pass

    def _cancel_reader_io(self) -> None:
        with self._native_thread_lock:
            handle, self._native_thread_handle = self._native_thread_handle, None
        if not handle:
            return
        try:
            api = _api()
            api["kernel32"].CancelSynchronousIo(handle)
            api["kernel32"].CloseHandle(handle)
        except Exception:
            pass

    def _run(self) -> None:
        self._register_reader_thread()
        self._wake.clear()
        while not self._stop.is_set():
            stream = None
            try:
                stream = self._connector(self.pipe_name)
                self._stream = stream
                if self.verify_server:
                    _verify_server(
                        getattr(stream, "handle", None),
                        allow_elevated_admin=self.allow_elevated_server,
                        expected_account=self.expected_account,
                    )
                token = self._token()
                if token:
                    self._send({"type": "auth", "token": token})
                self._connected = True
                self.connection_changed.emit(True)
                decoder = _MessageBuffer()
                while not self._stop.is_set():
                    data = stream.read(65536)
                    if not data:
                        raise ConnectionError("the sigmatch service closed the pipe")
                    for payload in decoder.feed(data):
                        self.message.emit(payload)
            except Exception as exc:
                if not self._stop.is_set():
                    self.error.emit(str(exc))
            finally:
                self._connected = False
                self._stream = None
                if stream is not None:
                    try:
                        stream.close()
                    except Exception:
                        pass
                self.connection_changed.emit(False)
            self._wake.wait(0.75)
            self._wake.clear()
        self._cancel_reader_io()


__all__ = [
    "DEFAULT_PIPE_NAME",
    "PipeClient",
    "_MessageBuffer",
    "_api",
    "_NamedPipeStream",
    "_open_named_pipe",
    "_verify_server",
]
