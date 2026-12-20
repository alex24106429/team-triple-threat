"""Settings helpers for Kestrel GUI: providers, preferences and autostart."""

from __future__ import annotations

import re
import subprocess
import sys
from dataclasses import dataclass

from PyQt6.QtCore import QSettings

DEFAULT_AUTOSTART_TASK = "Kestrel"
CUSTOM_PROVIDER_NAME = "Other / custom"


@dataclass(frozen=True)
class Provider:
    name: str
    base_url: str = ""
    model_placeholder: str = ""
    custom: bool = False


PROVIDERS: tuple[Provider, ...] = (
    Provider("OpenRouter", "https://openrouter.ai/api/v1", "nvidia/nemotron-3.5-super-vl:free"),
    Provider("OpenAI", "https://api.openai.com/v1", "gpt-6-luna"),
    Provider("Anthropic", "https://api.anthropic.com/v1", "claude-haiku-5.5"),
    Provider("Mistral AI", "https://api.mistral.ai/v1", "mistral-5-nano"),
    Provider("DeepSeek", "https://api.deepseek.com/v1", "deepseek-flash"),
    Provider("llama.cpp", "http://localhost:9931/v1", "local-model"),
    Provider(CUSTOM_PROVIDER_NAME, "", "Model name", custom=True),
)

DEFAULT_PROVIDER = PROVIDERS[0]


def provider_for_base_url(base_url: str | None) -> Provider | None:
    """Return the built-in provider matching *base_url*, if any."""

    candidate = str(base_url or "").strip().rstrip("/").casefold()
    if not candidate:
        return None
    for provider in PROVIDERS:
        if provider.custom or not provider.base_url:
            continue
        if provider.base_url.rstrip("/").casefold() == candidate:
            return provider
    return None


class AutostartError(RuntimeError):
    """Raised when the Kestrel GUI startup task cannot be changed."""


def task_xml_enabled(xml: str) -> bool:
    """Parse the enabled flag from ``schtasks /Query /XML`` output."""

    match = re.search(r"<Enabled>\s*(true|false)\s*</Enabled>", xml, re.I)
    if match is not None:
        return match.group(1).casefold() != "false"
    return True


class ScheduledTaskAutostart:
    """Enable or disable the Kestrel GUI logon task without touching the service."""

    def __init__(self, task_name: str = DEFAULT_AUTOSTART_TASK) -> None:
        self.task_name = task_name or DEFAULT_AUTOSTART_TASK

    @property
    def supported(self) -> bool:
        return sys.platform == "win32"

    def _run(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["schtasks.exe", *args],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=20,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )

    def query_enabled(self) -> bool | None:
        """Return the task state, or None when unsupported or unavailable."""

        if not self.supported:
            return None
        try:
            completed = self._run(
                "/Query", "/TN", self.task_name, "/XML"
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if completed.returncode != 0:
            return None
        return task_xml_enabled(completed.stdout or "")

    def set_enabled(self, enabled: bool) -> None:
        if not self.supported:
            raise AutostartError(
                "Starting Kestrel with Windows is only supported on Windows."
            )
        action = "/ENABLE" if enabled else "/DISABLE"
        try:
            completed = self._run("/Change", "/TN", self.task_name, action)
        except (OSError, subprocess.SubprocessError) as exc:
            raise AutostartError(
                f"Could not update the Windows startup task: {exc}"
            ) from exc
        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout or "").strip()
            if len(detail) > 300:
                detail = detail[:297].rstrip() + "..."
            message = (
                f"Could not {'enable' if enabled else 'disable'} the Kestrel "
                "startup task."
            )
            if detail:
                message += f" {detail}"
            raise AutostartError(message)


class Preferences:
    """Persistent GUI-only preferences (currently the notification toggle)."""

    KEY_NOTIFICATIONS = "notifications/enabled"

    def __init__(self, settings: QSettings | None = None) -> None:
        self._settings = settings or QSettings("sigmatch", "Kestrel")

    def notifications_enabled(self) -> bool:
        value = self._settings.value(self.KEY_NOTIFICATIONS, True)
        if isinstance(value, bool):
            return value
        if isinstance(value, (int, float)):
            return bool(value)
        return str(value).strip().casefold() not in {
            "0",
            "false",
            "no",
            "off",
        }

    def set_notifications_enabled(self, enabled: bool) -> None:
        self._settings.setValue(self.KEY_NOTIFICATIONS, bool(enabled))
        self._settings.sync()


__all__ = [
    "AutostartError",
    "CUSTOM_PROVIDER_NAME",
    "DEFAULT_AUTOSTART_TASK",
    "DEFAULT_PROVIDER",
    "Preferences",
    "PROVIDERS",
    "Provider",
    "ScheduledTaskAutostart",
    "provider_for_base_url",
    "task_xml_enabled",
]
