"""Offscreen tests for the Kestrel settings window and autostart helpers."""

from __future__ import annotations

import os
from types import SimpleNamespace

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PyQt6")

from PyQt6.QtCore import QObject, pyqtSignal
from PyQt6.QtWidgets import QApplication

from kestrel_gui.client import PipeClient
from kestrel_gui.settings import (
    CUSTOM_PROVIDER_NAME,
    DEFAULT_PROVIDER,
    PROVIDERS,
    AutostartError,
    Preferences,
    ScheduledTaskAutostart,
    provider_for_base_url,
    task_xml_enabled,
)
from kestrel_gui.window import KestrelWindow


@pytest.fixture(scope="session")
def qapp():
    app = QApplication.instance()
    if app is None:
        app = QApplication(["kestrel-settings-tests"])
    yield app


class FakeClient(QObject):
    message = pyqtSignal(object)
    connection_changed = pyqtSignal(bool)
    error = pyqtSignal(str)

    def __init__(self, connected: bool = True) -> None:
        super().__init__()
        self.connected = connected
        self.started = 0
        self.stopped = 0
        self.retries = 0
        self.get_requests: list[str] = []
        self.save_requests: list[dict] = []

    def start(self) -> None:
        self.started += 1

    def stop(self) -> None:
        self.stopped += 1

    def retry(self) -> bool:
        self.retries += 1
        return self.connected

    def request_settings(self, request_id=None):
        rid = request_id or "get-request"
        self.get_requests.append(rid)
        return rid

    def save_settings(
        self,
        *,
        base_url,
        model,
        api_key=None,
        clear_api_key=False,
        request_id=None,
    ):
        rid = request_id or "save-request"
        self.save_requests.append(
            {
                "request_id": rid,
                "base_url": base_url,
                "model": model,
                "api_key": api_key,
                "clear_api_key": clear_api_key,
            }
        )
        return rid

    # Aliases used by PipeClient/window fallbacks.
    send_settings_get = request_settings
    send_settings_set = save_settings


class FakeAutostart:
    def __init__(self, enabled: bool = True, available: bool = True) -> None:
        self.enabled = enabled
        self.available = available
        self.calls: list[bool] = []

    def query_enabled(self):
        return self.enabled if self.available else None

    def set_enabled(self, enabled: bool) -> None:
        self.calls.append(bool(enabled))
        self.enabled = bool(enabled)


class FakePreferences:
    def __init__(self, notifications: bool = True) -> None:
        self.notifications = notifications
        self.set_calls: list[bool] = []

    def notifications_enabled(self) -> bool:
        return self.notifications

    def set_notifications_enabled(self, enabled: bool) -> None:
        self.set_calls.append(bool(enabled))
        self.notifications = bool(enabled)


def _window(qapp, *, connected: bool = True, autostart=None, notifications=True):
    client = FakeClient(connected=connected)
    autostart = autostart or FakeAutostart()
    preferences = FakePreferences(notifications)
    window = KestrelWindow(
        client,
        auto_start=False,
        preferences=preferences,
        autostart=autostart,
    )
    return window, client, autostart, preferences


def _open_and_load(window, client, qapp, base_url, model, has_key=False, extra=None):
    window.open_settings()
    qapp.processEvents()
    assert client.get_requests
    rid = client.get_requests[-1]
    settings = {
        "base_url": base_url,
        "model": model,
        "api_key_configured": has_key,
    }
    if extra:
        settings.update(extra)
    client.message.emit(
        {
            "type": "settings",
            "request_id": rid,
            "ok": True,
            "settings": settings,
        }
    )
    qapp.processEvents()
    return window._settings_dialog


def test_providers_include_common_and_custom_option():
    names = [provider.name for provider in PROVIDERS]
    assert "OpenAI" in names
    assert "OpenRouter" in names
    assert "llama.cpp" in names
    assert CUSTOM_PROVIDER_NAME in names
    assert PROVIDERS[0] == DEFAULT_PROVIDER
    assert provider_for_base_url("https://api.openai.com/v1/").name == "OpenAI"
    assert provider_for_base_url("http://localhost:9931/v1").name == "llama.cpp"
    assert provider_for_base_url("https://my-llm.example.test/v1") is None
    assert provider_for_base_url("") is None


def test_task_xml_enabled_and_autostart_commands(monkeypatch):
    assert task_xml_enabled("<Settings></Settings>") is True
    assert task_xml_enabled("<Settings><Enabled>true</Enabled></Settings>") is True
    assert task_xml_enabled("<Settings><Enabled>false</Enabled></Settings>") is False
    assert task_xml_enabled("<Settings><Enabled>False</Enabled></Settings>") is False

    calls: list[tuple[str, ...]] = []
    responses = [
        SimpleNamespace(returncode=0, stdout="<Enabled>false</Enabled>", stderr=""),
        SimpleNamespace(returncode=1, stdout="", stderr="not found"),
        SimpleNamespace(returncode=0, stdout="", stderr=""),
        SimpleNamespace(returncode=0, stdout="", stderr=""),
        SimpleNamespace(returncode=2, stdout="", stderr="denied"),
    ]

    def fake_run(self, *args):
        calls.append(args)
        return responses.pop(0)

    monkeypatch.setattr(ScheduledTaskAutostart, "supported", property(lambda self: True))
    monkeypatch.setattr(ScheduledTaskAutostart, "_run", fake_run)
    manager = ScheduledTaskAutostart("KestrelTest")
    assert manager.query_enabled() is False
    assert manager.query_enabled() is None
    manager.set_enabled(False)
    assert calls[-1] == ("/Change", "/TN", "KestrelTest", "/DISABLE")
    manager.set_enabled(True)
    assert calls[-1] == ("/Change", "/TN", "KestrelTest", "/ENABLE")
    with pytest.raises(AutostartError):
        manager.set_enabled(True)


def test_preferences_parse_values():
    class FakeQSettings:
        def __init__(self, raw):
            self.raw = raw
            self.set_values = []
            self.synced = 0

        def value(self, key, default=None):
            return self.raw

        def setValue(self, key, value):
            self.set_values.append((key, value))

        def sync(self):
            self.synced += 1

    for raw, expected in [
        (True, True),
        (False, False),
        ("true", True),
        ("false", False),
        ("0", False),
        (1, True),
        (0, False),
    ]:
        fake = FakeQSettings(raw)
        prefs = Preferences(fake)
        assert prefs.notifications_enabled() is expected
        prefs.set_notifications_enabled(False)
        assert fake.set_values == [(Preferences.KEY_NOTIFICATIONS, False)]
        assert fake.synced == 1


def test_pipe_client_settings_requests_never_echo_key():
    sent = []
    client = PipeClient()
    client._send = lambda message: sent.append(message) or True

    rid = client.request_settings("req-1")
    assert rid == "req-1"
    assert sent[-1] == {"type": "settings_get", "request_id": "req-1"}

    rid = client.save_settings(
        base_url="https://api.openai.com/v1",
        model="gpt-6-luna",
        api_key="sk-new-key",
        request_id="req-2",
    )
    assert rid == "req-2"
    assert sent[-1] == {
        "type": "settings_set",
        "request_id": "req-2",
        "settings": {
            "base_url": "https://api.openai.com/v1",
            "model": "gpt-6-luna",
            "api_key": "sk-new-key",
        },
    }

    client.save_settings(
        base_url="https://api.openai.com/v1",
        model="gpt-6-luna",
        api_key="",
        request_id="req-3",
    )
    assert "api_key" not in sent[-1]["settings"]

    client.save_settings(
        base_url="https://api.openai.com/v1",
        model="gpt-6-luna",
        clear_api_key=True,
        request_id="req-4",
    )
    assert sent[-1]["settings"]["clear_api_key"] is True
    assert "api_key" not in sent[-1]["settings"]


def test_settings_button_opens_window_and_notifications_moved(qapp):
    window, client, _autostart, _prefs = _window(qapp)
    try:
        assert window._settings_button.text() == "Settings"
        assert not window._settings_dialog.isVisible()
        assert window._settings_dialog.isAncestorOf(window._notify_checkbox)
        assert window._notify_checkbox.window() is window._settings_dialog
        assert window._notify_checkbox.window() is not window
        # The main window controls row only contains label/settings/clear.
        window._settings_button.click()
        qapp.processEvents()
        assert window._settings_dialog.isVisible()
        assert window._notify_checkbox.text().startswith(
            "Show Windows notifications"
        )
        assert client.get_requests
    finally:
        window._settings_dialog.hide()
        window._closing = True
        window.close()
        qapp.processEvents()


def test_dialog_loads_public_settings_without_api_key(qapp):
    window, client, _autostart, _prefs = _window(qapp)
    try:
        dialog = _open_and_load(
            window,
            client,
            qapp,
            "https://api.openai.com/v1",
            "gpt-6-luna",
            has_key=True,
            extra={"api_key": "SENTINEL-MUST-NOT-APPEAR"},
        )
        assert dialog.llm_group.isEnabled()
        assert dialog.provider_combo.currentText() == "OpenAI"
        assert dialog.base_url_edit.text() == "https://api.openai.com/v1"
        assert dialog.base_url_edit.isReadOnly()
        assert dialog.model_edit.text() == "gpt-6-luna"
        assert dialog.api_key_edit.text() == ""
        assert dialog.api_key_edit.echoMode().name == "Password"
        assert "SENTINEL-MUST-NOT-APPEAR" not in dialog.api_key_edit.placeholderText()
        assert "SENTINEL-MUST-NOT-APPEAR" not in dialog.api_key_note.text()
        assert not dialog.clear_key_checkbox.isHidden()
    finally:
        window._settings_dialog.hide()
        window._closing = True
        window.close()
        qapp.processEvents()


def test_dialog_loads_custom_provider_and_saves_with_autostart(qapp):
    autostart = FakeAutostart(enabled=True)
    window, client, _autostart, prefs = _window(
        qapp, autostart=autostart, notifications=True
    )
    try:
        dialog = _open_and_load(
            window, client, qapp, "https://my-llm.example.test/v1", "custom-model"
        )
        assert dialog.provider_combo.currentText() == CUSTOM_PROVIDER_NAME
        assert not dialog.base_url_edit.isReadOnly()
        assert dialog.base_url_edit.text() == "https://my-llm.example.test/v1"

        dialog.provider_combo.setCurrentIndex(
            [p.name for p in PROVIDERS].index("OpenRouter")
        )
        assert dialog.base_url_edit.isReadOnly()
        assert dialog.base_url_edit.text() == "https://openrouter.ai/api/v1"
        dialog.provider_combo.setCurrentIndex(len(PROVIDERS) - 1)
        assert not dialog.base_url_edit.isReadOnly()
        dialog.base_url_edit.setText("https://custom.example.test/v1")
        dialog.model_edit.setText("my-model")
        dialog.api_key_edit.setText("sk-brand-new")
        dialog.notifications_checkbox.setChecked(False)
        dialog.autostart_checkbox.setChecked(False)
        dialog.save_button.click()
        qapp.processEvents()

        assert len(client.save_requests) == 1
        request = client.save_requests[0]
        assert request["base_url"] == "https://custom.example.test/v1"
        assert request["model"] == "my-model"
        assert request["api_key"] == "sk-brand-new"
        assert request["clear_api_key"] is False
        assert dialog.save_button.isEnabled() is False
        assert prefs.set_calls == []
        assert autostart.calls == []

        client.message.emit(
            {
                "type": "settings",
                "request_id": request["request_id"],
                "ok": True,
                "settings": {
                    "base_url": "https://custom.example.test/v1",
                    "model": "my-model",
                    "api_key_configured": True,
                },
            }
        )
        qapp.processEvents()
        assert not dialog.isVisible()
        assert dialog.api_key_edit.text() == ""
        assert prefs.notifications is False
        assert prefs.set_calls == [False]
        assert autostart.calls == [False]
        assert window.notifications_enabled is False
    finally:
        window._settings_dialog.hide()
        window._closing = True
        window.close()
        qapp.processEvents()


def test_dialog_clear_key_and_error_handling(qapp):
    window, client, _autostart, _prefs = _window(qapp)
    try:
        dialog = _open_and_load(
            window,
            client,
            qapp,
            "https://api.openai.com/v1",
            "gpt-6-luna",
            has_key=True,
        )
        dialog.clear_key_checkbox.setChecked(True)
        assert not dialog.api_key_edit.isEnabled()
        dialog.save_button.click()
        qapp.processEvents()
        request = client.save_requests[-1]
        assert request["clear_api_key"] is True
        assert request["api_key"] == ""

        client.message.emit(
            {
                "type": "settings",
                "request_id": request["request_id"],
                "ok": False,
                "error": {
                    "title": "Cannot save LLM settings",
                    "message": "Base URL is invalid.",
                },
            }
        )
        qapp.processEvents()
        assert dialog.isVisible()
        assert dialog.save_button.isEnabled()
        assert "Base URL is invalid" in dialog.last_error
        assert dialog.api_key_edit.text() == ""

        # Saving a valid replacement clears the password field after success.
        dialog.clear_key_checkbox.setChecked(False)
        dialog.api_key_edit.setText("sk-second-secret")
        dialog.save_button.click()
        qapp.processEvents()
        request = client.save_requests[-1]
        assert request["api_key"] == "sk-second-secret"
        client.message.emit(
            {
                "type": "settings",
                "request_id": request["request_id"],
                "ok": True,
                "settings": {
                    "base_url": "https://api.openai.com/v1",
                    "model": "gpt-6-luna",
                    "api_key_configured": True,
                },
            }
        )
        qapp.processEvents()
        assert not dialog.isVisible()
        assert dialog.api_key_edit.text() == ""
    finally:
        window._settings_dialog.hide()
        window._closing = True
        window.close()
        qapp.processEvents()


def test_dialog_validation_blocks_invalid_llm_save(qapp):
    window, client, _autostart, _prefs = _window(qapp)
    try:
        dialog = _open_and_load(
            window, client, qapp, "https://api.openai.com/v1", "gpt-6-luna"
        )
        dialog.provider_combo.setCurrentIndex(len(PROVIDERS) - 1)
        dialog.base_url_edit.setText("not-a-url")
        dialog.model_edit.setText("model")
        dialog.save_button.click()
        qapp.processEvents()
        assert client.save_requests == []
        assert dialog.isVisible()
        assert "valid http" in dialog.last_error or "base URL" in dialog.llm_status_label.text()

        dialog.base_url_edit.setText("https://ok.example.test/v1")
        dialog.model_edit.setText("")
        dialog.save_button.click()
        qapp.processEvents()
        assert client.save_requests == []
        assert "model" in dialog.llm_status_label.text().casefold()
    finally:
        window._settings_dialog.hide()
        window._closing = True
        window.close()
        qapp.processEvents()


def test_dialog_without_connection_disables_llm_but_keeps_notifications(qapp):
    window, client, _autostart, prefs = _window(qapp, connected=False)
    try:
        window.open_settings()
        qapp.processEvents()
        dialog = window._settings_dialog
        assert not dialog.llm_group.isEnabled()
        assert client.get_requests == []
        assert dialog.autostart_checkbox.isEnabled()

        # Saving only the GUI preferences works without the service.
        dialog.autostart_checkbox.setChecked(False)
        dialog.save_button.click()
        qapp.processEvents()
        assert not dialog.isVisible()
        assert prefs.set_calls == [True]
    finally:
        window._settings_dialog.hide()
        window._closing = True
        window.close()
        qapp.processEvents()


def test_dialog_unavailable_autostart_is_disabled(qapp):
    autostart = FakeAutostart(available=False)
    window, client, _autostart, _prefs = _window(qapp, autostart=autostart)
    try:
        _open_and_load(window, client, qapp, "", "")
        dialog = window._settings_dialog
        assert not dialog.autostart_checkbox.isEnabled()
        assert not dialog.autostart_status_label.isHidden()
        # Empty stored settings default the provider UI to OpenAI without
        # marking the form dirty; saving prefs does not send an empty update.
        before = len(client.save_requests)
        dialog.save_button.click()
        qapp.processEvents()
        assert len(client.save_requests) == before
        assert not dialog.isVisible()
    finally:
        window._settings_dialog.hide()
        window._closing = True
        window.close()
        qapp.processEvents()


def test_cancel_restores_live_notification_preview(qapp):
    window, client, _autostart, prefs = _window(qapp, notifications=True)
    try:
        _open_and_load(window, client, qapp, "", "")
        dialog = window._settings_dialog
        dialog.notifications_checkbox.setChecked(False)
        qapp.processEvents()
        assert window.notifications_enabled is False
        dialog.cancel_button.click()
        qapp.processEvents()
        assert window.notifications_enabled is True
        assert prefs.set_calls == []
        assert not dialog.isVisible()
    finally:
        window._settings_dialog.hide()
        window._closing = True
        window.close()
        qapp.processEvents()
