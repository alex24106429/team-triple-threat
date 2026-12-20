"""Secure storage for the service's OpenAI-compatible LLM configuration.

The background service owns the provider settings.  The whole settings payload
(base URL, model and API key) is encrypted at rest with Windows DPAPI under the
service account and written to ``%ProgramData%\\sigmatch\\llm.json`` with a
SYSTEM/Administrators-only DACL.  Only the public snapshot (base URL, model and
whether an API key is configured) is ever returned over IPC; the API key is
never sent to a GUI or written to logs.

The module is importable on every platform.  DPAPI protection is only available
on Windows; tests and development runs elsewhere can inject a different
``protector`` into :class:`LLMSettingsStore`.
"""

from __future__ import annotations

import base64
import binascii
import ctypes
import json
import os
import secrets
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit, urlunsplit

from .config import DEFAULT_SERVICE_NAME, _safe_name, program_data_dir

CONFIG_VERSION = 1
PROTECTION_DPAPI = "dpapi"
DPAPI_DESCRIPTION = "sigmatch LLM settings"
DPAPI_ENTROPY = b"sigmatch.llm.settings.v1"
CRYPTPROTECT_UI_FORBIDDEN = 0x1

MAX_BASE_URL_LENGTH = 2048
MAX_MODEL_LENGTH = 256
MAX_API_KEY_LENGTH = 8192
PRIVATE_FILE_SDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)"


class LLMSettingsError(ValueError):
    """A user-facing LLM settings validation or storage error."""


class SecretProtector(Protocol):
    scheme: str

    def protect(self, data: bytes) -> bytes: ...

    def unprotect(self, data: bytes) -> bytes: ...


def _has_control_characters(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def normalize_base_url(value: Any) -> str:
    """Validate and normalise an OpenAI-compatible base URL."""

    if value is None:
        raise LLMSettingsError("Base URL is required.")
    text = str(value).strip()
    if not text:
        raise LLMSettingsError("Base URL is required.")
    if len(text) > MAX_BASE_URL_LENGTH:
        raise LLMSettingsError("Base URL is too long.")
    if _has_control_characters(text):
        raise LLMSettingsError("Base URL contains invalid characters.")
    try:
        parsed = urlsplit(text)
        hostname = parsed.hostname
    except ValueError as exc:
        raise LLMSettingsError("Base URL is not valid.") from exc
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise LLMSettingsError("Base URL must start with http:// or https://.")
    if not hostname:
        raise LLMSettingsError("Base URL must include a host.")
    if parsed.username is not None or parsed.password is not None:
        raise LLMSettingsError("Base URL must not contain embedded credentials.")
    if parsed.fragment:
        raise LLMSettingsError("Base URL must not contain a fragment.")
    normalized = urlunsplit(
        (scheme, parsed.netloc, parsed.path.rstrip("/"), parsed.query, "")
    )
    return normalized


def normalize_model(value: Any) -> str:
    if value is None:
        raise LLMSettingsError("Model is required.")
    text = str(value).strip()
    if not text:
        raise LLMSettingsError("Model is required.")
    if len(text) > MAX_MODEL_LENGTH:
        raise LLMSettingsError("Model name is too long.")
    if _has_control_characters(text):
        raise LLMSettingsError("Model name contains invalid characters.")
    return text


def normalize_api_key(value: Any) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    if len(text) > MAX_API_KEY_LENGTH:
        raise LLMSettingsError("API key is too long.")
    if _has_control_characters(text):
        raise LLMSettingsError("API key contains invalid characters.")
    return text


@dataclass
class LLMSettings:
    """Service-internal settings including the secret API key.

    ``api_key`` is excluded from ``repr`` so accidental logging cannot expose
    it.  Use :meth:`public` for anything that may cross an IPC boundary.
    """

    base_url: str = ""
    model: str = ""
    api_key: str = field(default="", repr=False)

    def public(self) -> dict[str, Any]:
        """Return the non-secret snapshot that is safe to send to a GUI."""

        return {
            "base_url": self.base_url,
            "model": self.model,
            "api_key_configured": bool(self.api_key),
        }


def default_llm_settings_path(service_name: str = DEFAULT_SERVICE_NAME) -> Path:
    """Return the per-service secure LLM settings file path."""

    name = (service_name or DEFAULT_SERVICE_NAME).casefold()
    if name in {DEFAULT_SERVICE_NAME.casefold(), "sigmatch-run"}:
        return program_data_dir() / "llm.json"
    return program_data_dir() / f"llm-{_safe_name(service_name)}.json"


# ---------------------------------------------------------------------------
# Windows DPAPI
# ---------------------------------------------------------------------------


class _DataBlob(ctypes.Structure):
    _fields_ = [
        ("cbData", ctypes.c_uint32),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


def _dpapi_call(data: bytes, *, protect: bool) -> bytes:
    if sys.platform != "win32":
        raise LLMSettingsError(
            "Windows DPAPI is required to store LLM settings securely."
        )
    from ctypes import wintypes

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    def make_blob(raw: bytes) -> tuple[_DataBlob, Any]:
        if not raw:
            return _DataBlob(0, None), None
        buffer = ctypes.create_string_buffer(raw, len(raw))
        blob = _DataBlob(
            len(raw), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char))
        )
        return blob, buffer

    input_blob, _input_buffer = make_blob(data)
    entropy_blob, _entropy_buffer = make_blob(DPAPI_ENTROPY)
    output_blob = _DataBlob()

    if protect:
        crypt32.CryptProtectData.argtypes = [
            ctypes.POINTER(_DataBlob),
            wintypes.LPCWSTR,
            ctypes.POINTER(_DataBlob),
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(_DataBlob),
        ]
        crypt32.CryptProtectData.restype = wintypes.BOOL
        ok = crypt32.CryptProtectData(
            ctypes.byref(input_blob),
            DPAPI_DESCRIPTION,
            ctypes.byref(entropy_blob),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(output_blob),
        )
        action = "encrypt"
    else:
        crypt32.CryptUnprotectData.argtypes = [
            ctypes.POINTER(_DataBlob),
            ctypes.c_void_p,
            ctypes.POINTER(_DataBlob),
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(_DataBlob),
        ]
        crypt32.CryptUnprotectData.restype = wintypes.BOOL
        ok = crypt32.CryptUnprotectData(
            ctypes.byref(input_blob),
            None,
            ctypes.byref(entropy_blob),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(output_blob),
        )
        action = "decrypt"

    if not ok:
        error = ctypes.get_last_error()
        raise LLMSettingsError(
            f"Windows DPAPI could not {action} the LLM settings (error {error})."
        )
    try:
        if not output_blob.pbData or output_blob.cbData == 0:
            return b""
        return ctypes.string_at(output_blob.pbData, output_blob.cbData)
    finally:
        if output_blob.pbData:
            try:
                kernel32.LocalFree(
                    ctypes.cast(output_blob.pbData, ctypes.c_void_p)
                )
            except Exception:
                pass


class DPAPIProtector:
    """Encrypt settings with the service account's Windows DPAPI key."""

    scheme = PROTECTION_DPAPI

    def protect(self, data: bytes) -> bytes:
        return _dpapi_call(data, protect=True)

    def unprotect(self, data: bytes) -> bytes:
        return _dpapi_call(data, protect=False)


def default_secret_protector() -> SecretProtector:
    if sys.platform != "win32":
        raise LLMSettingsError(
            "Windows DPAPI is required to store LLM settings securely."
        )
    return DPAPIProtector()


# ---------------------------------------------------------------------------
# Private file creation
# ---------------------------------------------------------------------------

_WIN_FILE_API: dict[str, Any] | None = None


def _win_file_api() -> dict[str, Any]:
    global _WIN_FILE_API
    if _WIN_FILE_API is not None:
        return _WIN_FILE_API
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    class SECURITY_ATTRIBUTES(ctypes.Structure):
        _fields_ = [
            ("nLength", wintypes.DWORD),
            ("lpSecurityDescriptor", ctypes.c_void_p),
            ("bInheritHandle", wintypes.BOOL),
        ]

    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.ULONG),
    ]
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = (
        wintypes.BOOL
    )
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
    kernel32.WriteFile.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    kernel32.WriteFile.restype = wintypes.BOOL
    kernel32.FlushFileBuffers.argtypes = [wintypes.HANDLE]
    kernel32.FlushFileBuffers.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    kernel32.DeleteFileW.argtypes = [wintypes.LPCWSTR]
    kernel32.DeleteFileW.restype = wintypes.BOOL
    _WIN_FILE_API = {
        "kernel32": kernel32,
        "advapi32": advapi32,
        "wintypes": wintypes,
        "SECURITY_ATTRIBUTES": SECURITY_ATTRIBUTES,
    }
    return _WIN_FILE_API


def _windows_write_private(path: Path, data: bytes) -> None:
    api = _win_file_api()
    kernel32 = api["kernel32"]
    advapi32 = api["advapi32"]
    wintypes = api["wintypes"]
    SECURITY_ATTRIBUTES = api["SECURITY_ATTRIBUTES"]

    descriptor = ctypes.c_void_p()
    if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        PRIVATE_FILE_SDDL, 1, ctypes.byref(descriptor), None
    ):
        raise OSError(
            ctypes.get_last_error(),
            "cannot build the private settings file security descriptor",
        )
    try:
        attributes = SECURITY_ATTRIBUTES()
        attributes.nLength = ctypes.sizeof(SECURITY_ATTRIBUTES)
        attributes.lpSecurityDescriptor = descriptor
        attributes.bInheritHandle = 0
        ctypes.set_last_error(0)
        handle = kernel32.CreateFileW(
            str(path),
            0x40000000,  # GENERIC_WRITE
            0,
            ctypes.byref(attributes),
            1,  # CREATE_NEW
            0x80,  # FILE_ATTRIBUTE_NORMAL
            None,
        )
        invalid = ctypes.c_void_p(-1).value
        if handle in (None, 0, invalid):
            error = ctypes.get_last_error()
            raise OSError(error, "cannot create the private settings file", str(path))
        try:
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
                    error = ctypes.get_last_error()
                    raise OSError(
                        error, "cannot write the private settings file", str(path)
                    )
                if written.value <= 0:
                    raise OSError("cannot write the private settings file")
                offset += int(written.value)
            kernel32.FlushFileBuffers(handle)
        finally:
            kernel32.CloseHandle(handle)
    finally:
        if descriptor:
            kernel32.LocalFree(descriptor)


def _write_private_file(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
    try:
        if sys.platform == "win32":
            _windows_write_private(temporary, data)
        else:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            fd = os.open(str(temporary), flags, 0o600)
            try:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(data)
                    handle.flush()
                    os.fsync(handle.fileno())
            except Exception:
                try:
                    os.close(fd)
                except OSError:
                    pass
                raise
        os.replace(temporary, path)
    except Exception:
        try:
            temporary.unlink()
        except OSError:
            pass
        raise


# ---------------------------------------------------------------------------
# Store
# ---------------------------------------------------------------------------


class LLMSettingsStore:
    """Read and update the service-owned LLM settings file."""

    def __init__(
        self,
        path: str | Path | None = None,
        *,
        service_name: str = DEFAULT_SERVICE_NAME,
        protector: SecretProtector | None = None,
    ) -> None:
        self.path = (
            Path(path)
            if path is not None
            else default_llm_settings_path(service_name)
        )
        self._protector = protector

    @property
    def protector(self) -> SecretProtector:
        if self._protector is None:
            self._protector = default_secret_protector()
        return self._protector

    def load(self) -> LLMSettings:
        """Load the internal settings, decrypting them only inside the service."""

        try:
            raw = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return LLMSettings()
        except OSError as exc:
            raise LLMSettingsError(
                f"cannot read the LLM settings file {self.path}: {exc}"
            ) from exc
        try:
            envelope = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise LLMSettingsError(
                "the stored LLM settings file is not valid JSON."
            ) from exc
        if not isinstance(envelope, Mapping):
            raise LLMSettingsError("the stored LLM settings file is invalid.")
        if int(envelope.get("version") or 0) != CONFIG_VERSION:
            raise LLMSettingsError("the stored LLM settings version is unsupported.")
        protector = self.protector
        scheme = str(envelope.get("protection") or "")
        if scheme != protector.scheme:
            raise LLMSettingsError(
                "the stored LLM settings protection method is not supported."
            )
        encoded = envelope.get("payload")
        if not isinstance(encoded, str) or not encoded:
            raise LLMSettingsError("the stored LLM settings payload is missing.")
        try:
            protected = base64.b64decode(encoded.encode("ascii"), validate=True)
        except (ValueError, binascii.Error) as exc:
            raise LLMSettingsError(
                "the stored LLM settings payload is corrupted."
            ) from exc
        try:
            plain = protector.unprotect(protected)
        except LLMSettingsError:
            raise
        except Exception as exc:
            raise LLMSettingsError(
                "cannot decrypt the stored LLM settings."
            ) from exc
        try:
            payload = json.loads(plain.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise LLMSettingsError(
                "the decrypted LLM settings payload is corrupted."
            ) from exc
        if not isinstance(payload, Mapping):
            raise LLMSettingsError("the decrypted LLM settings payload is invalid.")
        try:
            base_url = normalize_base_url(payload.get("base_url"))
            model = normalize_model(payload.get("model"))
            api_key = normalize_api_key(payload.get("api_key"))
        except LLMSettingsError as exc:
            raise LLMSettingsError(f"stored LLM settings are invalid: {exc}") from exc
        return LLMSettings(base_url=base_url, model=model, api_key=api_key)

    def save(self, settings: LLMSettings) -> None:
        validated = LLMSettings(
            base_url=normalize_base_url(settings.base_url),
            model=normalize_model(settings.model),
            api_key=normalize_api_key(settings.api_key),
        )
        payload = json.dumps(
            {
                "base_url": validated.base_url,
                "model": validated.model,
                "api_key": validated.api_key,
            },
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        protector = self.protector
        try:
            protected = protector.protect(payload)
        except LLMSettingsError:
            raise
        except Exception as exc:
            raise LLMSettingsError("cannot encrypt the LLM settings.") from exc
        envelope = {
            "version": CONFIG_VERSION,
            "protection": protector.scheme,
            "payload": base64.b64encode(protected).decode("ascii"),
        }
        data = (json.dumps(envelope, indent=2) + "\n").encode("utf-8")
        try:
            _write_private_file(self.path, data)
        except OSError as exc:
            raise LLMSettingsError(
                f"cannot write the LLM settings file {self.path}: {exc}"
            ) from exc

    def public(self) -> dict[str, Any]:
        """Return only the non-secret settings snapshot."""

        return self.load().public()

    def update(self, values: Mapping[str, Any]) -> dict[str, Any]:
        """Validate and store an update, returning the public snapshot.

        Omitting ``api_key`` (or sending a blank one) keeps the currently
        stored key.  Setting ``clear_api_key`` to true removes it.
        """

        if not isinstance(values, Mapping):
            raise LLMSettingsError("the settings update must be an object.")
        existing = self.load()
        base_url = (
            normalize_base_url(values.get("base_url"))
            if "base_url" in values
            else existing.base_url
        )
        if not base_url:
            raise LLMSettingsError("Base URL is required.")
        model = (
            normalize_model(values.get("model"))
            if "model" in values
            else existing.model
        )
        if not model:
            raise LLMSettingsError("Model is required.")
        if bool(values.get("clear_api_key")):
            api_key = ""
        else:
            incoming_key = values.get("api_key")
            if incoming_key is None:
                api_key = existing.api_key
            else:
                normalized_key = normalize_api_key(incoming_key)
                api_key = normalized_key or existing.api_key
        updated = LLMSettings(
            base_url=base_url,
            model=model,
            api_key=api_key,
        )
        self.save(updated)
        return updated.public()


def load_llm_settings(service_name: str = DEFAULT_SERVICE_NAME) -> LLMSettings:
    """Convenience helper for service-side LLM callers."""

    return LLMSettingsStore(service_name=service_name).load()


__all__ = [
    "CONFIG_VERSION",
    "DPAPIProtector",
    "LLMSettings",
    "LLMSettingsError",
    "LLMSettingsStore",
    "PROTECTION_DPAPI",
    "default_llm_settings_path",
    "default_secret_protector",
    "load_llm_settings",
    "normalize_api_key",
    "normalize_base_url",
    "normalize_model",
]
