"""Secured local IPC between the sigmatch service and the desktop GUI.

The wire format is newline-delimited JSON over a Windows named pipe.  The
service is the pipe server; the GUI is the only supported client.

Security is enforced in four layers:

* The pipe DACL grants access only to ``NT AUTHORITY\\SYSTEM`` and
  ``BUILTIN\\Administrators`` and carries a High mandatory integrity label.
* ``PIPE_REJECT_REMOTE_CLIENTS`` and a permanently-open
  ``FILE_FLAG_FIRST_PIPE_INSTANCE`` anchor prevent remote connections and pipe
  squatting.
* The server inspects the connected client process token (elevation, enabled
  Administrators membership, integrity level) and, when configured, the client
  image path and Authenticode signature.
* The client verifies that the pipe server is running as SYSTEM (or the
  configured service account) and opens the pipe with identification-only
  impersonation.

The pure-Python framing, queue and message builders are importable on every
platform so the protocol can be tested without Windows or administrator rights.
"""

from __future__ import annotations

import ctypes
import hmac
import json
import logging
import os
import secrets
import subprocess
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Protocol, runtime_checkable

DEFAULT_PIPE_NAME = r"\\.\pipe\sigmatch"

# CreateNamedPipe / pipe mode flags.
PIPE_ACCESS_DUPLEX = 0x00000003
PIPE_TYPE_MESSAGE = 0x00000004
PIPE_READMODE_MESSAGE = 0x00000002
PIPE_WAIT = 0x00000000
PIPE_REJECT_REMOTE_CLIENTS = 0x00000008
FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000

ERROR_PIPE_CONNECTED = 535
ERROR_PIPE_BUSY = 231
ERROR_BROKEN_PIPE = 109
ERROR_NO_DATA = 232
ERROR_ACCESS_DENIED = 5
ERROR_OPERATION_ABORTED = 995
ERROR_INSUFFICIENT_BUFFER = 122
ERROR_ALREADY_EXISTS = 183
THREAD_TERMINATE = 0x0001
GENERIC_WRITE = 0x40000000
CREATE_NEW = 1
FILE_ATTRIBUTE_NORMAL = 0x80
DACL_SECURITY_INFORMATION = 0x00000004

INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

# Protected DACL: SYSTEM and Administrators only.  A High mandatory label
# prevents Low/Medium/AppContainer processes from reading or writing the pipe.
PIPE_SECURITY_DESCRIPTOR = (
    "D:P(A;;GA;;;SY)(A;;GA;;;BA)S:(ML;;NRNW;;;HI)"
)

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
TOKEN_QUERY = 0x0008
TOKEN_USER = 1
TOKEN_GROUPS = 2
TOKEN_ELEVATION = 20
TOKEN_INTEGRITY_LEVEL = 25
SECURITY_MANDATORY_HIGH_RID = 0x00003000
SE_GROUP_ENABLED = 0x00000004
SE_GROUP_USE_FOR_DENY_ONLY = 0x00000010


class SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", ctypes.c_uint32),
        ("lpSecurityDescriptor", ctypes.c_void_p),
        ("bInheritHandle", ctypes.c_int),
    ]


class IpcError(RuntimeError):
    """Base class for IPC failures."""


class ClientVerificationError(IpcError):
    """A named-pipe client failed the service-side identity checks."""


@dataclass(frozen=True)
class ClientIdentity:
    pid: int
    image: str
    elevated: bool
    admin: bool
    integrity: int
    user: str


@runtime_checkable
class IpcPublisher(Protocol):
    """What :class:`sigmatch.monitor.Monitor` needs from the pipe server."""

    @property
    def connected(self) -> bool: ...

    def publish_hello(self, state: str, **fields: Any) -> None: ...

    def publish_status(self, state: str, **fields: Any) -> None: ...

    def publish_progress(
        self, stage: str, current: int, total: int, path: str = ""
    ) -> None: ...

    def publish_event(self, event: Any, rules: Iterable[Any]) -> None: ...

    def close(self) -> None: ...


class NullPublisher:
    """No-op publisher used by tests and ``--no-pipe`` runs."""

    connected = False

    def publish_hello(self, state: str, **fields: Any) -> None:
        pass

    def publish_status(self, state: str, **fields: Any) -> None:
        pass

    def publish_progress(
        self, stage: str, current: int, total: int, path: str = ""
    ) -> None:
        pass

    def publish_event(self, event: Any, rules: Iterable[Any]) -> None:
        pass

    def close(self) -> None:
        pass


# ---------------------------------------------------------------------------
# Framing and messages
# ---------------------------------------------------------------------------


def encode_message(message: Mapping[str, Any]) -> bytes:
    """Encode one IPC message as a single UTF-8 JSON line."""

    return (
        json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        + b"\n"
    )


class MessageBuffer:
    """Incremental newline-delimited JSON decoder."""

    def __init__(self, *, max_buffer: int = 4 * 1024 * 1024) -> None:
        self._buffer = bytearray()
        self._max_buffer = max(1024, max_buffer)
        self.dropped = 0

    def feed(self, data: bytes) -> list[dict[str, Any]]:
        if not data:
            return []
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
                self.dropped += 1
                continue
            if isinstance(payload, dict):
                messages.append(payload)
            else:
                self.dropped += 1
        if len(self._buffer) > self._max_buffer:
            self._buffer.clear()
            self.dropped += 1
        return messages

    def clear(self) -> None:
        self._buffer.clear()


class BoundedEventQueue:
    """Thread-safe queue that drops old unmatched events under backpressure.

    Control messages (hello/progress/status) are never preferred over events,
    but the oldest unmatched event is always dropped first, mirroring the GUI's
    table trimming policy.  If the queue holds only matches, the oldest match is
    dropped; if it holds only control messages, the oldest control message goes.
    """

    def __init__(self, maxlen: int = 2000) -> None:
        self._maxlen = max(1, int(maxlen))
        self._items: deque[dict[str, Any]] = deque()
        self._condition = threading.Condition()
        self.dropped = 0

    def put(self, message: Mapping[str, Any]) -> None:
        with self._condition:
            if len(self._items) >= self._maxlen:
                self._drop_one_locked()
            self._items.append(dict(message))
            self._condition.notify()

    def _drop_one_locked(self) -> None:
        for index, item in enumerate(self._items):
            if item.get("type") == "event" and not item.get("rules"):
                del self._items[index]
                self.dropped += 1
                return
        for index, item in enumerate(self._items):
            if item.get("type") == "event":
                del self._items[index]
                self.dropped += 1
                return
        if self._items:
            self._items.popleft()
            self.dropped += 1

    def get(self, timeout: float | None = None) -> dict[str, Any] | None:
        with self._condition:
            if not self._items:
                self._condition.wait(timeout)
            if self._items:
                return self._items.popleft()
            return None

    def clear(self) -> None:
        with self._condition:
            self._items.clear()
            self._condition.notify_all()

    def snapshot(self) -> list[dict[str, Any]]:
        with self._condition:
            return list(self._items)

    def __len__(self) -> int:
        with self._condition:
            return len(self._items)


def rule_payload(rule: Any) -> dict[str, Any]:
    return {
        "title": getattr(rule, "title", ""),
        "id": getattr(rule, "id", ""),
        "level": getattr(rule, "level", "informational"),
        "status": getattr(rule, "status", ""),
        "category": getattr(rule, "category", "generic"),
        "description": getattr(rule, "description", ""),
        "tags": list(getattr(rule, "tags", ()) or ()),
        "references": list(getattr(rule, "references", ()) or ()),
        "path": getattr(rule, "path", ""),
    }


def event_payload(event: Any, rules: Iterable[Any]) -> dict[str, Any]:
    return {
        "type": "event",
        "event": event.to_output(),
        "rules": [rule_payload(rule) for rule in rules],
    }


def hello_payload(state: str, **fields: Any) -> dict[str, Any]:
    payload = {"type": "hello", "state": state}
    payload.update({key: value for key, value in fields.items() if value is not None})
    return payload


def status_payload(state: str, **fields: Any) -> dict[str, Any]:
    payload = {"type": "status", "state": state}
    payload.update({key: value for key, value in fields.items() if value is not None})
    return payload


def progress_payload(
    stage: str, current: int, total: int, path: str = ""
) -> dict[str, Any]:
    return {
        "type": "progress",
        "stage": stage,
        "current": int(current),
        "total": int(total),
        "path": path,
    }


def problem_payload(problem: Any) -> dict[str, str]:
    if isinstance(problem, Mapping):
        return {
            "title": str(problem.get("title") or "sigmatch problem"),
            "message": str(problem.get("message") or ""),
            "details": str(problem.get("details") or ""),
        }
    return {
        "title": str(getattr(problem, "title", "sigmatch problem")),
        "message": str(getattr(problem, "message", "")),
        "details": str(getattr(problem, "details", "")),
    }


def is_retry_message(message: Mapping[str, Any]) -> bool:
    return str(message.get("type") or "").casefold() == "retry"


def is_settings_get_message(message: Mapping[str, Any]) -> bool:
    return str(message.get("type") or "").casefold() == "settings_get"


def is_settings_set_message(message: Mapping[str, Any]) -> bool:
    return str(message.get("type") or "").casefold() == "settings_set"


def settings_response_payload(
    request_id: Any,
    *,
    ok: bool,
    settings: Mapping[str, Any] | None = None,
    error: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a GUI-bound settings response that can never carry credentials.

    Only the explicit public fields are copied.  Even if a callback accidentally
    includes an ``api_key`` field, it is dropped here before serialisation.
    """

    payload: dict[str, Any] = {
        "type": "settings",
        "request_id": str(request_id) if request_id is not None else "",
        "ok": bool(ok),
    }
    if ok:
        source = settings if isinstance(settings, Mapping) else {}
        payload["settings"] = {
            "base_url": str(source.get("base_url") or ""),
            "model": str(source.get("model") or ""),
            "api_key_configured": bool(
                source.get("api_key_configured", source.get("has_api_key", False))
            ),
        }
    else:
        source_error = error if isinstance(error, Mapping) else {}
        payload["error"] = {
            "title": str(source_error.get("title") or "LLM settings error"),
            "message": str(source_error.get("message") or ""),
        }
    return payload


# ---------------------------------------------------------------------------
# Windows API plumbing
# ---------------------------------------------------------------------------

_WIN_API: dict[str, Any] | None = None


def _win32_api() -> dict[str, Any]:
    """Load and configure the Win32 entry points used by this module."""

    global _WIN_API
    if _WIN_API is not None:
        return _WIN_API
    if sys.platform != "win32":
        raise IpcError("Windows named pipes are only available on Windows")

    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    wintrust = ctypes.WinDLL("wintrust", use_last_error=True)

    kernel32.CreateNamedPipeW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(SECURITY_ATTRIBUTES),
    ]
    kernel32.CreateNamedPipeW.restype = wintypes.HANDLE
    kernel32.ConnectNamedPipe.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    kernel32.ConnectNamedPipe.restype = wintypes.BOOL
    kernel32.DisconnectNamedPipe.argtypes = [wintypes.HANDLE]
    kernel32.DisconnectNamedPipe.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.CancelSynchronousIo.argtypes = [wintypes.HANDLE]
    kernel32.CancelSynchronousIo.restype = wintypes.BOOL
    kernel32.GetCurrentThreadId.restype = wintypes.DWORD
    kernel32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenThread.restype = wintypes.HANDLE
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
    kernel32.PeekNamedPipe.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD),
    ]
    kernel32.PeekNamedPipe.restype = wintypes.BOOL
    kernel32.GetNamedPipeClientProcessId.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(wintypes.ULONG),
    ]
    kernel32.GetNamedPipeClientProcessId.restype = wintypes.BOOL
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
    kernel32.CreateDirectoryW.argtypes = [
        wintypes.LPCWSTR,
        ctypes.POINTER(SECURITY_ATTRIBUTES),
    ]
    kernel32.CreateDirectoryW.restype = wintypes.BOOL
    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(SECURITY_ATTRIBUTES),
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.DeleteFileW.argtypes = [wintypes.LPCWSTR]
    kernel32.DeleteFileW.restype = wintypes.BOOL

    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.ULONG),
    ]
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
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
    advapi32.SetFileSecurityW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.c_void_p,
    ]
    advapi32.SetFileSecurityW.restype = wintypes.BOOL

    _WIN_API = {
        "kernel32": kernel32,
        "advapi32": advapi32,
        "wintrust": wintrust,
        "wintypes": wintypes,
    }
    return _WIN_API


def _close_handle(handle: Any) -> None:
    if handle in (None, 0, INVALID_HANDLE_VALUE):
        return
    try:
        _win32_api()["kernel32"].CloseHandle(handle)
    except Exception:
        pass


def _security_attributes() -> tuple[Any, Any]:
    api = _win32_api()
    descriptor = ctypes.c_void_p()
    if not api["advapi32"].ConvertStringSecurityDescriptorToSecurityDescriptorW(
        PIPE_SECURITY_DESCRIPTOR, 1, ctypes.byref(descriptor), None
    ):
        raise IpcError(
            "cannot build the named-pipe security descriptor: "
            f"Windows error {ctypes.get_last_error()}"
        )
    attributes = SECURITY_ATTRIBUTES()
    attributes.nLength = ctypes.sizeof(SECURITY_ATTRIBUTES)
    attributes.lpSecurityDescriptor = descriptor
    attributes.bInheritHandle = 0
    return attributes, descriptor


def _sid_to_string(sid: Any) -> str:
    api = _win32_api()
    wintypes = api["wintypes"]
    string = wintypes.LPWSTR()
    if not api["advapi32"].ConvertSidToStringSidW(sid, ctypes.byref(string)):
        return ""
    try:
        return str(string.value or "")
    finally:
        api["kernel32"].LocalFree(ctypes.cast(string, ctypes.c_void_p))


def _token_elevation(token: Any) -> bool:
    api = _win32_api()
    wintypes = api["wintypes"]

    class _TokenElevation(ctypes.Structure):
        _fields_ = [("TokenIsElevated", wintypes.DWORD)]

    value = _TokenElevation()
    size = wintypes.DWORD()
    if not api["advapi32"].GetTokenInformation(
        token,
        TOKEN_ELEVATION,
        ctypes.byref(value),
        ctypes.sizeof(value),
        ctypes.byref(size),
    ):
        return False
    return bool(value.TokenIsElevated)


def _token_integrity(token: Any) -> int:
    api = _win32_api()
    wintypes = api["wintypes"]

    class SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]

    class _TokenMandatoryLabel(ctypes.Structure):
        _fields_ = [("Label", SID_AND_ATTRIBUTES)]

    size = wintypes.DWORD()
    api["advapi32"].GetTokenInformation(
        token, TOKEN_INTEGRITY_LEVEL, None, 0, ctypes.byref(size)
    )
    if size.value == 0:
        return 0
    buffer = ctypes.create_string_buffer(size.value)
    if not api["advapi32"].GetTokenInformation(
        token,
        TOKEN_INTEGRITY_LEVEL,
        buffer,
        size.value,
        ctypes.byref(size),
    ):
        return 0
    label = ctypes.cast(buffer, ctypes.POINTER(_TokenMandatoryLabel)).contents
    sid = label.Label.Sid
    count_ptr = api["advapi32"].GetSidSubAuthorityCount(sid)
    if not count_ptr:
        return 0
    count = int(count_ptr[0])
    if count <= 0:
        return 0
    rid_ptr = api["advapi32"].GetSidSubAuthority(sid, count - 1)
    if not rid_ptr:
        return 0
    return int(rid_ptr[0])


def _token_admin(token: Any) -> bool:
    """Return True for an *enabled* BUILTIN\\Administrators group.

    UAC split tokens also contain ``S-1-5-32-544`` but mark it
    ``SE_GROUP_USE_FOR_DENY_ONLY``; that must not count as admin membership.
    """

    api = _win32_api()
    wintypes = api["wintypes"]

    class SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]

    class _TokenGroups(ctypes.Structure):
        _fields_ = [
            ("GroupCount", wintypes.DWORD),
            ("Groups", SID_AND_ATTRIBUTES * 1),
        ]

    size = wintypes.DWORD()
    api["advapi32"].GetTokenInformation(
        token, TOKEN_GROUPS, None, 0, ctypes.byref(size)
    )
    if size.value == 0:
        return False
    buffer = ctypes.create_string_buffer(size.value)
    if not api["advapi32"].GetTokenInformation(
        token, TOKEN_GROUPS, buffer, size.value, ctypes.byref(size)
    ):
        return False
    groups = ctypes.cast(buffer, ctypes.POINTER(_TokenGroups)).contents
    array_type = SID_AND_ATTRIBUTES * int(groups.GroupCount)
    entries = ctypes.cast(
        ctypes.addressof(groups) + _TokenGroups.Groups.offset,
        ctypes.POINTER(array_type),
    ).contents
    for entry in entries:
        if (
            _sid_to_string(entry.Sid) == "S-1-5-32-544"
            and (entry.Attributes & SE_GROUP_ENABLED)
            and not (entry.Attributes & SE_GROUP_USE_FOR_DENY_ONLY)
        ):
            return True
    return False


def _token_user(token: Any) -> str:
    api = _win32_api()
    wintypes = api["wintypes"]

    class SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]

    class _TokenUser(ctypes.Structure):
        _fields_ = [("User", SID_AND_ATTRIBUTES)]

    size = wintypes.DWORD()
    api["advapi32"].GetTokenInformation(token, TOKEN_USER, None, 0, ctypes.byref(size))
    if size.value == 0:
        return ""
    buffer = ctypes.create_string_buffer(size.value)
    if not api["advapi32"].GetTokenInformation(
        token, TOKEN_USER, buffer, size.value, ctypes.byref(size)
    ):
        return ""
    user = ctypes.cast(buffer, ctypes.POINTER(_TokenUser)).contents
    return _sid_to_string(user.User.Sid)


def _token_identity(token: Any) -> tuple[bool, bool, int, str]:
    return (
        _token_elevation(token),
        _token_admin(token),
        _token_integrity(token),
        _token_user(token),
    )


def process_identity(process_id: int) -> tuple[str, bool, bool, int, str]:
    """Return ``(image, elevated, admin, integrity, user)`` for a process."""

    api = _win32_api()
    wintypes = api["wintypes"]
    kernel32 = api["kernel32"]
    advapi32 = api["advapi32"]
    process = kernel32.OpenProcess(
        PROCESS_QUERY_LIMITED_INFORMATION, False, int(process_id)
    )
    if not process:
        raise ClientVerificationError(
            f"cannot open process {process_id} for verification "
            f"(Windows error {ctypes.get_last_error()})"
        )
    try:
        size = wintypes.DWORD(32768)
        buffer = ctypes.create_unicode_buffer(size.value)
        if not kernel32.QueryFullProcessImageNameW(
            process, 0, buffer, ctypes.byref(size)
        ):
            raise ClientVerificationError(
                f"cannot read the image path for process {process_id} "
                f"(Windows error {ctypes.get_last_error()})"
            )
        image = str(buffer.value)

        token = wintypes.HANDLE()
        if not advapi32.OpenProcessToken(process, TOKEN_QUERY, ctypes.byref(token)):
            raise ClientVerificationError(
                f"cannot open the token for process {process_id} "
                f"(Windows error {ctypes.get_last_error()})"
            )
        try:
            elevated, admin, integrity, user = _token_identity(token)
        finally:
            _close_handle(token)
        return image, elevated, admin, integrity, user
    finally:
        _close_handle(process)


# -- Authenticode -----------------------------------------------------------


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_uint32),
        ("Data2", ctypes.c_uint16),
        ("Data3", ctypes.c_uint16),
        ("Data4", ctypes.c_ubyte * 8),
    ]


_WINTRUST_ACTION_GENERIC_VERIFY_V2 = _GUID(
    0x00AAC56B,
    0xCD44,
    0x11D0,
    (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE),
)


def _powershell_signature_valid(path: str) -> bool:
    """Fallback for catalog-signed files where WinVerifyTrust reports none.

    This spawns PowerShell from the service (only on GUI connect), so it may
    itself appear in Sysmon process/image-load telemetry.  It is deliberately
    not on the event hot path.
    """

    escaped = str(path).replace("'", "''")
    script = (
        "(Get-AuthenticodeSignature -LiteralPath '"
        + escaped
        + "').Status.ToString()"
    )
    try:
        completed = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                script,
            ],
            capture_output=True,
            text=True,
            timeout=20,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return completed.returncode == 0 and completed.stdout.strip().casefold() == "valid"


def _verify_authenticode(path: str) -> bool:
    api = _win32_api()
    wintypes = api["wintypes"]

    class WINTRUST_FILE_INFO(ctypes.Structure):
        _fields_ = [
            ("cbStruct", wintypes.DWORD),
            ("pcwszFilePath", wintypes.LPCWSTR),
            ("hFile", wintypes.HANDLE),
            ("pgKnownSubject", ctypes.c_void_p),
        ]

    class WINTRUST_DATA(ctypes.Structure):
        _fields_ = [
            ("cbStruct", wintypes.DWORD),
            ("pPolicyCallbackData", ctypes.c_void_p),
            ("pSIPClientData", ctypes.c_void_p),
            ("dwUIChoice", wintypes.DWORD),
            ("fdwRevocationChecks", wintypes.DWORD),
            ("dwUnionChoice", wintypes.DWORD),
            ("pFile", ctypes.POINTER(WINTRUST_FILE_INFO)),
            ("dwStateAction", wintypes.DWORD),
            ("hWVTStateData", wintypes.HANDLE),
            ("pwszURLReference", wintypes.LPCWSTR),
            ("dwProvFlags", wintypes.DWORD),
            ("dwUIContext", wintypes.DWORD),
            ("pSignatureSettings", ctypes.c_void_p),
        ]

    file_info = WINTRUST_FILE_INFO()
    file_info.cbStruct = ctypes.sizeof(WINTRUST_FILE_INFO)
    file_info.pcwszFilePath = str(path)
    data = WINTRUST_DATA()
    data.cbStruct = ctypes.sizeof(WINTRUST_DATA)
    data.dwUIChoice = 2  # WTD_UI_NONE
    data.fdwRevocationChecks = 0  # WTD_REVOKE_NONE
    data.dwUnionChoice = 1  # WTD_CHOICE_FILE
    data.pFile = ctypes.pointer(file_info)
    data.dwStateAction = 1  # WTD_STATEACTION_VERIFY
    data.dwProvFlags = 0x100  # WTD_SAFER_FLAG
    api["wintrust"].WinVerifyTrust.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(_GUID),
        ctypes.c_void_p,
    ]
    api["wintrust"].WinVerifyTrust.restype = ctypes.c_long
    try:
        result = api["wintrust"].WinVerifyTrust(
            None,
            ctypes.byref(_WINTRUST_ACTION_GENERIC_VERIFY_V2),
            ctypes.byref(data),
        )
        if result == 0:
            return True
        # TRUST_E_NOSIGNATURE / TRUST_E_SUBJECT_FORM_UNKNOWN: catalog-signed
        # Windows binaries legitimately return this from WinVerifyTrust on some
        # builds.  Fall back to the same Authenticode status PowerShell exposes.
        if (result & 0xFFFFFFFF) in {0x800B0100, 0x800B0003}:
            return _powershell_signature_valid(path)
        return False
    finally:
        data.dwStateAction = 2  # WTD_STATEACTION_CLOSE
        try:
            api["wintrust"].WinVerifyTrust(
                None,
                ctypes.byref(_WINTRUST_ACTION_GENERIC_VERIFY_V2),
                ctypes.byref(data),
            )
        except Exception:
            pass


def _authenticode_thumbprint(path: str) -> str:
    """Return the signer thumbprint using PowerShell (best effort).

    Like :func:`_powershell_signature_valid`, this runs only during GUI
    authentication, never while processing Sysmon events.
    """

    escaped = str(path).replace("'", "''")
    script = (
        "(Get-AuthenticodeSignature -LiteralPath '"
        + escaped
        + "').SignerCertificate.Thumbprint"
    )
    try:
        completed = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                script,
            ],
            capture_output=True,
            text=True,
            timeout=20,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    if completed.returncode != 0:
        return ""
    return "".join(completed.stdout.split()).upper()


def verify_client(
    pipe_handle: Any,
    *,
    allowed_gui_exe: str = "",
    verify_signature: bool = True,
    thumbprint: str = "",
) -> ClientIdentity:
    """Verify the process on the other end of a connected named pipe."""

    if sys.platform != "win32":
        raise ClientVerificationError("client verification requires Windows")
    api = _win32_api()
    wintypes = api["wintypes"]
    kernel32 = api["kernel32"]
    process_id = wintypes.ULONG()
    if not kernel32.GetNamedPipeClientProcessId(
        pipe_handle, ctypes.byref(process_id)
    ):
        raise ClientVerificationError(
            "cannot read the named-pipe client process id "
            f"(Windows error {ctypes.get_last_error()})"
        )
    pid = int(process_id.value)
    image, elevated, admin, integrity, user = process_identity(pid)
    if not elevated:
        raise ClientVerificationError(
            f"client process {pid} ({image}) is not elevated"
        )
    if not admin:
        raise ClientVerificationError(
            f"client process {pid} ({image}) has no enabled Administrators group"
        )
    if integrity < SECURITY_MANDATORY_HIGH_RID:
        raise ClientVerificationError(
            f"client process {pid} ({image}) has integrity level "
            f"0x{integrity:x}, below High"
        )

    if allowed_gui_exe:
        expected = os.path.normcase(os.path.realpath(allowed_gui_exe))
        actual = os.path.normcase(os.path.realpath(image))
        if actual != expected:
            raise ClientVerificationError(
                f"client image {image!r} does not match the configured GUI "
                f"({allowed_gui_exe!r})"
            )
        if verify_signature:
            if not _verify_authenticode(image):
                raise ClientVerificationError(
                    f"client image {image!r} has no valid Authenticode signature"
                )
            if thumbprint:
                actual_thumbprint = _authenticode_thumbprint(image)
                if actual_thumbprint.casefold() != thumbprint.replace(" ", "").casefold():
                    raise ClientVerificationError(
                        f"client image {image!r} signer thumbprint does not match"
                    )

    return ClientIdentity(
        pid=pid,
        image=image,
        elevated=elevated,
        admin=admin,
        integrity=integrity,
        user=user,
    )


# ---------------------------------------------------------------------------
# Pipe server
# ---------------------------------------------------------------------------


def create_token_file(path: str | Path, logger: logging.Logger) -> tuple[str, Path | None]:
    """Create a fresh dev-mode token with an admin-only ACL at creation time.

    Returns ``(token, created_path)``.  The token is regenerated on every
    service/foreground start; the file is removed when the pipe server closes.
    """

    token = secrets.token_hex(32)
    token_path = Path(path)
    if sys.platform != "win32":
        try:
            token_path.parent.mkdir(parents=True, exist_ok=True)
            token_path.write_text(token + "\n", encoding="ascii")
            token_path.chmod(0o600)
            return token, token_path
        except OSError as exc:
            logger.warning("cannot write the GUI token file %s: %s", token_path, exc)
            return token, None

    api = _win32_api()
    kernel32 = api["kernel32"]
    advapi32 = api["advapi32"]
    wintypes = api["wintypes"]
    descriptor = None
    try:
        attributes, descriptor = _security_attributes()
        # Create missing ancestors first: CreateDirectoryW only creates one
        # level, and --gui-token-path may point below a new directory tree.
        token_path.parent.parent.mkdir(parents=True, exist_ok=True)
        directory_path = token_path.parent
        directory = str(directory_path)
        ctypes.set_last_error(0)
        if not kernel32.CreateDirectoryW(directory, ctypes.byref(attributes)):
            error = ctypes.get_last_error()
            if error != ERROR_ALREADY_EXISTS:
                logger.warning(
                    "cannot create the GUI token directory %s (Windows error %s)",
                    directory,
                    error,
                )
                return token, None
            # Tighten an existing directory as well; the file ACL below is the
            # primary protection, but this closes the inherited-permissions gap.
            # Never tighten a drive root (for example C:\gui.secret).
            if directory_path.parent != directory_path and not advapi32.SetFileSecurityW(
                directory, DACL_SECURITY_INFORMATION, descriptor
            ):
                logger.debug(
                    "cannot tighten the GUI token directory %s (Windows error %s)",
                    directory,
                    ctypes.get_last_error(),
                )
        # Delete a stale file, then CREATE_NEW.  If deletion failed because
        # another process still holds the file, CreateFileW fails safely rather
        # than reusing an existing untrusted DACL.
        kernel32.DeleteFileW(str(token_path))
        ctypes.set_last_error(0)
        handle = kernel32.CreateFileW(
            str(token_path),
            GENERIC_WRITE,
            0,
            ctypes.byref(attributes),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
        if handle in (None, 0, INVALID_HANDLE_VALUE):
            logger.warning(
                "cannot create the GUI token file %s (Windows error %s)",
                token_path,
                ctypes.get_last_error(),
            )
            return token, None
        try:
            data = (token + "\n").encode("ascii")
            written = wintypes.DWORD()
            if not kernel32.WriteFile(
                handle, data, len(data), ctypes.byref(written), None
            ) or written.value != len(data):
                logger.warning(
                    "cannot write the GUI token file %s (Windows error %s)",
                    token_path,
                    ctypes.get_last_error(),
                )
                return token, None
        finally:
            _close_handle(handle)
        return token, token_path
    except Exception as exc:
        logger.warning("cannot create the GUI token file %s: %s", token_path, exc)
        return token, None
    finally:
        if descriptor:
            try:
                kernel32.LocalFree(descriptor)
            except Exception:
                pass


class PipeServer:
    """Named-pipe server with a bounded, non-blocking publisher."""

    def __init__(
        self,
        *,
        pipe_name: str = DEFAULT_PIPE_NAME,
        queue_size: int = 2000,
        max_instances: int = 4,
        allowed_gui_exe: str = "",
        verify_signature: bool = True,
        thumbprint: str = "",
        allow_dev_gui: bool = False,
        token_path: str | Path | None = None,
        on_retry: Callable[[], None] | None = None,
        on_settings_get: Callable[[], Mapping[str, Any]] | None = None,
        on_settings_set: (
            Callable[[Mapping[str, Any]], Mapping[str, Any]] | None
        ) = None,
        logger: logging.Logger | None = None,
        enabled: bool = True,
    ) -> None:
        self.pipe_name = pipe_name or DEFAULT_PIPE_NAME
        self.allowed_gui_exe = allowed_gui_exe or ""
        self.verify_signature = bool(verify_signature)
        self.thumbprint = thumbprint or ""
        self.allow_dev_gui = bool(allow_dev_gui)
        self.token_path = Path(token_path) if token_path else None
        self.on_retry = on_retry
        self.on_settings_get = on_settings_get
        self.on_settings_set = on_settings_set
        self.logger = logger or logging.getLogger("sigmatch.ipc")
        self._enabled = bool(enabled) and sys.platform == "win32"
        self._queue = BoundedEventQueue(queue_size)
        # Retained for configuration compatibility; only one pipe instance is
        # created and reused sequentially (see _create_pipe_handle).
        self._max_instances = max(1, min(254, int(max_instances)))
        self._connected = threading.Event()
        self._stop = threading.Event()
        self._client_done = threading.Event()
        self._hello: dict[str, Any] = hello_payload("starting")
        self._token: str | None = None
        self._token_path: Path | None = None
        self._anchor: Any = None
        self._listener: Any = None
        self._connected_handle: Any = None
        self._security_descriptor: Any = None
        self._threads: list[threading.Thread] = []
        self._writer_thread: threading.Thread | None = None
        self._reader_thread: threading.Thread | None = None
        self._thread_handles: dict[str, Any] = {}
        self._thread_handle_lock = threading.Lock()
        self._closed_pipe_handles: set[int] = set()
        self._pipe_handle_lock = threading.Lock()
        self.bind_error: str = ""

    @property
    def enabled(self) -> bool:
        return self._enabled

    @property
    def connected(self) -> bool:
        return self._connected.is_set()

    def start(self) -> None:
        if not self._enabled:
            if sys.platform != "win32":
                self.logger.info("named-pipe IPC is disabled outside Windows")
            return
        if self._threads:
            return
        self._stop.clear()
        self._client_done.clear()
        with self._pipe_handle_lock:
            self._closed_pipe_handles.clear()
        if self.allow_dev_gui and not self.allowed_gui_exe:
            path = self.token_path
            if path is None:
                path = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "sigmatch" / "gui.secret"
            self._token, created_path = create_token_file(path, self.logger)
            # Even if creation failed, remember the intended path so close()
            # removes a stale token file from an earlier run.
            self._token_path = created_path or Path(path)
        thread = threading.Thread(
            target=self._accept_loop,
            name="sigmatch-pipe-accept",
            daemon=True,
        )
        self._threads.append(thread)
        thread.start()

    def publish_hello(self, state: str, **fields: Any) -> None:
        self._hello = hello_payload(state, **fields)
        if self.connected:
            self._queue.put(self._hello)

    def publish_status(self, state: str, **fields: Any) -> None:
        # Keep the cached hello current so a GUI that connects later sees the
        # service's real state/totals, not the totals from startup.
        self._hello.update(
            {key: value for key, value in fields.items() if value is not None}
        )
        self._hello["state"] = state
        if not self.connected:
            return
        self._queue.put(status_payload(state, **fields))

    def publish_progress(
        self, stage: str, current: int, total: int, path: str = ""
    ) -> None:
        if not self.connected:
            return
        self._queue.put(progress_payload(stage, current, total, path))

    def publish_event(self, event: Any, rules: Iterable[Any]) -> None:
        # Counting is cheap; serialization is paid only while a GUI is
        # connected.  The cached hello keeps current totals for late clients.
        rule_list = rules if isinstance(rules, (list, tuple)) else list(rules)
        self._hello["total_events"] = int(self._hello.get("total_events") or 0) + 1
        self._hello["total_matches"] = (
            int(self._hello.get("total_matches") or 0) + len(rule_list)
        )
        if not self.connected:
            return
        self._queue.put(event_payload(event, rule_list))

    def close(self) -> None:
        self._stop.set()
        # Wake the writer immediately; it may be waiting on the queue.
        self._queue.clear()
        current = threading.current_thread()
        threads = [
            thread
            for thread in list(self._threads)
            + [self._writer_thread, self._reader_thread]
            if thread is not None and thread is not current
        ]
        # CancelSynchronousIo only interrupts I/O already in flight.  Retry it
        # while the workers unwind; closing the pipe handle before they exit can
        # block CloseHandle behind a synchronous ConnectNamedPipe/WriteFile.
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            self._cancel_synchronous_io()
            alive = [thread for thread in threads if thread.is_alive()]
            if not alive:
                break
            for thread in alive:
                thread.join(timeout=0.02)
        self._cancel_synchronous_io()
        if any(thread.is_alive() for thread in threads):
            # Last-resort fallback only: close the pipe handles and give the
            # workers one final short join window.
            self._close_pipe_handle(self._listener)
            self._close_pipe_handle(self._connected_handle)
            self._close_pipe_handle(self._anchor)
            for thread in threads:
                if thread.is_alive():
                    thread.join(timeout=0.5)
        self._close_thread_handles()
        accept_alive = any(
            thread.name == "sigmatch-pipe-accept" and thread.is_alive()
            for thread in self._threads
        )
        self._listener = None
        self._connected_handle = None
        self._anchor = None
        self._connected.clear()
        self._queue.clear()
        self._threads.clear()
        self._writer_thread = None
        self._reader_thread = None
        if not accept_alive:
            # The accept loop's finally also frees it; leave it alone if a
            # pathological timeout left that thread still running.
            self._free_security_descriptor()
        if self._token_path is not None:
            try:
                self._token_path.unlink()
            except OSError:
                pass
            self._token_path = None
        self._token = None

    # -- server internals --------------------------------------------------

    def _register_thread(self, name: str) -> Any:
        if self._stop.is_set():
            return None
        try:
            api = _win32_api()
            kernel32 = api["kernel32"]
            thread_id = kernel32.GetCurrentThreadId()
            handle = kernel32.OpenThread(THREAD_TERMINATE, False, thread_id)
            if not handle:
                return None
            with self._thread_handle_lock:
                previous = self._thread_handles.get(name)
                self._thread_handles[name] = handle
            if previous and previous != handle:
                _close_handle(previous)
            return handle
        except Exception:
            return None

    def _unregister_thread(self, name: str, handle: Any) -> None:
        if not handle:
            return
        with self._thread_handle_lock:
            if self._thread_handles.get(name) == handle:
                self._thread_handles.pop(name, None)
            else:
                return
        _close_handle(handle)

    def _cancel_synchronous_io(self) -> None:
        try:
            api = _win32_api()
            kernel32 = api["kernel32"]
        except Exception:
            return
        with self._thread_handle_lock:
            handles = list(self._thread_handles.values())
        for handle in handles:
            try:
                kernel32.CancelSynchronousIo(handle)
            except Exception:
                pass

    def _close_thread_handles(self) -> None:
        with self._thread_handle_lock:
            handles = list(self._thread_handles.values())
            self._thread_handles.clear()
        for handle in handles:
            _close_handle(handle)

    def _close_pipe_handle(self, handle: Any) -> None:
        if handle in (None, 0, INVALID_HANDLE_VALUE):
            return
        try:
            key = int(handle)
        except (TypeError, ValueError):
            key = id(handle)
        with self._pipe_handle_lock:
            if key in self._closed_pipe_handles:
                return
            self._closed_pipe_handles.add(key)
        _close_handle(handle)

    def _free_security_descriptor(self) -> None:
        descriptor, self._security_descriptor = self._security_descriptor, None
        if not descriptor:
            return
        try:
            _win32_api()["kernel32"].LocalFree(descriptor)
        except Exception:
            pass

    def _create_pipe_handle(self, attributes: Any, *, first: bool = False) -> Any:
        api = _win32_api()
        kernel32 = api["kernel32"]
        open_mode = PIPE_ACCESS_DUPLEX
        if first:
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE
        pipe_mode = (
            PIPE_TYPE_MESSAGE
            | PIPE_READMODE_MESSAGE
            | PIPE_WAIT
            | PIPE_REJECT_REMOTE_CLIENTS
        )
        ctypes.set_last_error(0)
        handle = kernel32.CreateNamedPipeW(
            self.pipe_name,
            open_mode,
            pipe_mode,
            # Only one instance is created and reused sequentially; a second
            # concurrent client gets ERROR_PIPE_BUSY.
            1,
            64 * 1024,
            64 * 1024,
            0,
            ctypes.byref(attributes),
        )
        if handle in (None, 0, INVALID_HANDLE_VALUE):
            error = ctypes.get_last_error()
            if first:
                self.bind_error = (
                    f"cannot create the pipe {self.pipe_name!r} "
                    f"(Windows error {error}); refusing to bind"
                )
                self.logger.error(self.bind_error)
                self._stop.set()
            else:
                self.logger.debug(
                    "cannot create named pipe %s (Windows error %s)",
                    self.pipe_name,
                    error,
                )
            return None
        return handle

    def _accept_loop(self) -> None:
        thread_handle = self._register_thread("accept")
        attributes = None
        descriptor = None
        handle = None
        try:
            attributes, descriptor = _security_attributes()
            self._security_descriptor = descriptor
            # Keep the FIRST_PIPE_INSTANCE handle open for the lifetime of the
            # server and reuse it for every client.  Reusing the handle means
            # the pipe name never disappears between connections, so a squatter
            # cannot win a race after the first client disconnects.
            handle = self._create_pipe_handle(attributes, first=True)
            if handle is None:
                return
            self._anchor = handle
            while not self._stop.is_set():
                self._listener = handle
                if not self._wait_for_client(handle):
                    if self._stop.is_set():
                        break
                    try:
                        _win32_api()["kernel32"].DisconnectNamedPipe(handle)
                    except Exception:
                        pass
                    continue
                try:
                    self._authenticate(handle)
                except Exception as exc:
                    self.logger.warning("rejected named-pipe client: %s", exc)
                    self._disconnect(handle)
                    continue
                self._serve(handle)
        except Exception:
            self.logger.exception("named-pipe accept loop failed")
            self._stop.set()
        finally:
            self._anchor = None
            self._close_pipe_handle(handle)
            self._free_security_descriptor()
            self._unregister_thread("accept", thread_handle)

    def _wait_for_client(self, handle: Any) -> bool:
        api = _win32_api()
        ctypes.set_last_error(0)
        if api["kernel32"].ConnectNamedPipe(handle, None):
            return True
        error = ctypes.get_last_error()
        if error == ERROR_PIPE_CONNECTED:
            return True
        if error in {ERROR_OPERATION_ABORTED, ERROR_BROKEN_PIPE, ERROR_NO_DATA}:
            return False
        self.logger.debug("ConnectNamedPipe failed (Windows error %s)", error)
        return False

    def _authenticate(self, handle: Any) -> None:
        if not self.allowed_gui_exe and not self.allow_dev_gui:
            raise ClientVerificationError(
                "no GUI is authorised: configure allowed_gui_exe or enable "
                "allow_dev_gui in the service configuration"
            )
        identity = verify_client(
            handle,
            allowed_gui_exe=self.allowed_gui_exe,
            verify_signature=self.verify_signature,
            thumbprint=self.thumbprint,
        )
        if not self.allowed_gui_exe:
            message = self._read_one(handle, timeout=5.0)
            if str(message.get("type") or "").casefold() != "auth":
                raise ClientVerificationError("the GUI did not send an auth message")
            supplied = str(message.get("token") or "")
            if not self._token or not hmac.compare_digest(supplied, self._token):
                raise ClientVerificationError("the GUI auth token is invalid")
        self.logger.info(
            "GUI connected: pid=%s image=%s user=%s integrity=0x%x",
            identity.pid,
            identity.image,
            identity.user,
            identity.integrity,
        )

    def _read_one(self, handle: Any, *, timeout: float) -> dict[str, Any]:
        api = _win32_api()
        wintypes = api["wintypes"]
        kernel32 = api["kernel32"]
        buffer = ctypes.create_string_buffer(64 * 1024)
        decoder = MessageBuffer()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and not self._stop.is_set():
            available = wintypes.DWORD()
            if not kernel32.PeekNamedPipe(
                handle, None, 0, None, ctypes.byref(available), None
            ):
                raise ClientVerificationError(
                    "cannot peek the named pipe "
                    f"(Windows error {ctypes.get_last_error()})"
                )
            if available.value:
                read = wintypes.DWORD()
                if not kernel32.ReadFile(
                    handle,
                    buffer,
                    len(buffer),
                    ctypes.byref(read),
                    None,
                ):
                    raise ClientVerificationError(
                        "cannot read the auth message "
                        f"(Windows error {ctypes.get_last_error()})"
                    )
                messages = decoder.feed(buffer.raw[: read.value])
                if messages:
                    return messages[0]
            time.sleep(0.05)
        raise ClientVerificationError("timed out waiting for the GUI auth message")

    def _serve(self, handle: Any) -> None:
        self._connected_handle = handle
        self._client_done.clear()
        self._connected.set()
        try:
            self._write_all(handle, encode_message(self._hello))
            self._writer_thread = threading.Thread(
                target=self._writer_loop,
                args=(handle,),
                name="sigmatch-pipe-writer",
                daemon=True,
            )
            self._reader_thread = threading.Thread(
                target=self._reader_loop,
                args=(handle,),
                name="sigmatch-pipe-reader",
                daemon=True,
            )
            self._writer_thread.start()
            self._reader_thread.start()
            while not self._stop.is_set() and not self._client_done.is_set():
                self._client_done.wait(0.2)
        finally:
            self._connected.clear()
            self._connected_handle = None
            self._queue.clear()
            self._disconnect(handle)
            current = threading.current_thread()
            for thread in (self._writer_thread, self._reader_thread):
                if thread is not None and thread is not current:
                    thread.join(timeout=2.0)
            self._writer_thread = None
            self._reader_thread = None

    def _writer_loop(self, handle: Any) -> None:
        thread_handle = self._register_thread("writer")
        try:
            while not self._stop.is_set() and not self._client_done.is_set():
                message = self._queue.get(timeout=0.2)
                if message is None:
                    continue
                try:
                    self._write_all(handle, encode_message(message))
                except Exception as exc:
                    self.logger.debug("named-pipe write failed: %s", exc)
                    self._client_done.set()
                    return
        finally:
            self._unregister_thread("writer", thread_handle)

    def _reader_loop(self, handle: Any) -> None:
        thread_handle = self._register_thread("reader")
        api = _win32_api()
        wintypes = api["wintypes"]
        kernel32 = api["kernel32"]
        buffer = ctypes.create_string_buffer(64 * 1024)
        decoder = MessageBuffer()
        try:
            # Poll with PeekNamedPipe instead of holding a blocking ReadFile on
            # the same synchronous handle the writer thread uses.  A pending
            # synchronous read can block WriteFile on some Windows versions,
            # which would stall the event stream even though the GUI is healthy.
            while not self._stop.is_set() and not self._client_done.is_set():
                available = wintypes.DWORD()
                if not kernel32.PeekNamedPipe(
                    handle, None, 0, None, ctypes.byref(available), None
                ):
                    self._client_done.set()
                    return
                if not available.value:
                    time.sleep(0.02)
                    continue
                read = wintypes.DWORD()
                if not kernel32.ReadFile(
                    handle, buffer, len(buffer), ctypes.byref(read), None
                ):
                    self._client_done.set()
                    return
                if read.value == 0:
                    self._client_done.set()
                    return
                for message in decoder.feed(buffer.raw[: read.value]):
                    self._handle_client_message(message)
        finally:
            self._unregister_thread("reader", thread_handle)

    def _handle_client_message(self, message: Mapping[str, Any]) -> None:
        """Dispatch one GUI -> service control message."""

        if is_retry_message(message):
            if self.on_retry is not None:
                try:
                    self.on_retry()
                except Exception:
                    self.logger.exception("retry callback failed")
            return
        if is_settings_get_message(message):
            request_id = message.get("request_id")
            if self.on_settings_get is None:
                self._queue.put(
                    settings_response_payload(
                        request_id,
                        ok=False,
                        error={
                            "title": "LLM settings unavailable",
                            "message": "This service does not expose LLM settings.",
                        },
                    )
                )
                return
            try:
                public = self.on_settings_get()
            except ValueError as exc:
                self.logger.warning("cannot load LLM settings: %s", exc)
                self._queue.put(
                    settings_response_payload(
                        request_id,
                        ok=False,
                        error={
                            "title": "Cannot load LLM settings",
                            "message": str(exc)
                            or "The stored LLM settings could not be loaded.",
                        },
                    )
                )
                return
            except Exception as exc:
                self.logger.warning(
                    "cannot load LLM settings (%s)", type(exc).__name__
                )
                self._queue.put(
                    settings_response_payload(
                        request_id,
                        ok=False,
                        error={
                            "title": "Cannot load LLM settings",
                            "message": "The stored LLM settings could not be loaded.",
                        },
                    )
                )
                return
            self._queue.put(
                settings_response_payload(request_id, ok=True, settings=public)
            )
            return
        if is_settings_set_message(message):
            request_id = message.get("request_id")
            values = message.get("settings")
            if not isinstance(values, Mapping):
                self._queue.put(
                    settings_response_payload(
                        request_id,
                        ok=False,
                        error={
                            "title": "Cannot save LLM settings",
                            "message": "The settings update must be a JSON object.",
                        },
                    )
                )
                return
            if self.on_settings_set is None:
                self._queue.put(
                    settings_response_payload(
                        request_id,
                        ok=False,
                        error={
                            "title": "LLM settings unavailable",
                            "message": "This service does not expose LLM settings.",
                        },
                    )
                )
                return
            try:
                public = self.on_settings_set(values)
            except ValueError as exc:
                self.logger.warning("cannot save LLM settings: %s", exc)
                self._queue.put(
                    settings_response_payload(
                        request_id,
                        ok=False,
                        error={
                            "title": "Cannot save LLM settings",
                            "message": str(exc)
                            or "The LLM settings could not be saved.",
                        },
                    )
                )
                return
            except Exception as exc:
                self.logger.warning(
                    "cannot save LLM settings (%s)", type(exc).__name__
                )
                self._queue.put(
                    settings_response_payload(
                        request_id,
                        ok=False,
                        error={
                            "title": "Cannot save LLM settings",
                            "message": "The LLM settings could not be saved.",
                        },
                    )
                )
                return
            self._queue.put(
                settings_response_payload(request_id, ok=True, settings=public)
            )

    def _write_all(self, handle: Any, data: bytes) -> None:
        api = _win32_api()
        wintypes = api["wintypes"]
        kernel32 = api["kernel32"]
        offset = 0
        while offset < len(data):
            chunk = data[offset:]
            written = wintypes.DWORD()
            if not kernel32.WriteFile(
                handle,
                chunk,
                len(chunk),
                ctypes.byref(written),
                None,
            ):
                raise IpcError(
                    f"named-pipe write failed (Windows error {ctypes.get_last_error()})"
                )
            if written.value <= 0:
                raise IpcError("named-pipe write returned zero bytes")
            offset += written.value

    def _disconnect(self, handle: Any) -> None:
        try:
            _win32_api()["kernel32"].DisconnectNamedPipe(handle)
        except Exception:
            pass
