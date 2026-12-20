"""Settings window for Kestrel GUI."""

from __future__ import annotations

import uuid
from typing import Any, Mapping
from urllib.parse import urlsplit

from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QGroupBox,
    QLabel,
    QLineEdit,
    QVBoxLayout,
    QWidget,
)

from .settings import (
    DEFAULT_PROVIDER,
    PROVIDERS,
    AutostartError,
    ScheduledTaskAutostart,
    provider_for_base_url,
)


def _valid_base_url(value: str) -> bool:
    text = value.strip()
    if not text:
        return False
    try:
        parsed = urlsplit(text)
    except ValueError:
        return False
    return (
        parsed.scheme.casefold() in {"http", "https"}
        and bool(parsed.hostname)
        and parsed.username is None
        and parsed.password is None
    )


class SettingsDialog(QDialog):
    """Notification, autostart and service-owned LLM provider settings."""

    def __init__(
        self,
        host: QWidget,
        *,
        autostart: ScheduledTaskAutostart | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent or host)
        self._host = host
        self._autostart = autostart or ScheduledTaskAutostart()
        self.setWindowTitle("Kestrel settings")
        self.setMinimumWidth(520)
        self._llm_loaded = False
        self._llm_baseline: tuple[int, str, str, str, bool] | None = None
        self._requests: dict[str, str] = {}
        self._busy = False
        self._original_notifications = True
        self._autostart_initial: bool | None = None
        self._autostart_available = False
        self._last_error = ""

        self._response_timer = QTimer(self)
        self._response_timer.setSingleShot(True)
        self._response_timer.setInterval(10_000)
        self._response_timer.timeout.connect(self._request_timed_out)

        self._build_ui()
        self._update_provider_controls()
        self._update_key_controls()

    # -- UI construction ---------------------------------------------------

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 12)
        layout.setSpacing(10)

        general = QGroupBox("General", self)
        general_layout = QVBoxLayout(general)
        general_layout.setSpacing(6)

        self.notifications_checkbox = QCheckBox(
            "Show Windows notifications for high and critical alerts", general
        )
        self.notifications_toggled = self.notifications_checkbox.toggled
        self.notifications_checkbox.toggled.connect(self._notifications_toggled)
        general_layout.addWidget(self.notifications_checkbox)

        self.autostart_checkbox = QCheckBox(
            "Start Kestrel GUI when I sign in", general
        )
        general_layout.addWidget(self.autostart_checkbox)

        self.autostart_note = QLabel(
            "The Kestrel background service keeps running at startup even when "
            "the GUI is not started automatically.",
            general,
        )
        self.autostart_note.setWordWrap(True)
        self.autostart_note.setStyleSheet("QLabel { color: #666; font-size: 10px; }")
        general_layout.addWidget(self.autostart_note)

        self.autostart_status_label = QLabel("", general)
        self.autostart_status_label.setWordWrap(True)
        self.autostart_status_label.setStyleSheet(
            "QLabel { color: #8a4b08; font-size: 10px; }"
        )
        self.autostart_status_label.hide()
        general_layout.addWidget(self.autostart_status_label)
        self._general_status_label = QLabel("", general)
        self._general_status_label.setWordWrap(True)
        self._general_status_label.setStyleSheet(
            "QLabel { color: #b00020; font-size: 10px; }"
        )
        self._general_status_label.hide()
        general_layout.addWidget(self._general_status_label)
        layout.addWidget(general)

        self.llm_group = QGroupBox("AI agent triage provider", self)
        llm_layout = QVBoxLayout(self.llm_group)
        llm_layout.setSpacing(6)

        form = QFormLayout()
        form.setLabelAlignment(Qt.AlignmentFlag.AlignRight)
        form.setHorizontalSpacing(10)
        form.setVerticalSpacing(6)

        self.provider_combo = QComboBox(self.llm_group)
        for provider in PROVIDERS:
            self.provider_combo.addItem(provider.name)
        self.provider_combo.currentIndexChanged.connect(
            self._provider_changed
        )
        form.addRow("Provider:", self.provider_combo)

        self.base_url_edit = QLineEdit(self.llm_group)
        self.base_url_edit.setPlaceholderText("https://api.example.com/v1")
        form.addRow("Base URL:", self.base_url_edit)

        self.model_edit = QLineEdit(self.llm_group)
        self.model_edit.setPlaceholderText("Model name")
        form.addRow("Model:", self.model_edit)

        self.api_key_edit = QLineEdit(self.llm_group)
        self.api_key_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.api_key_edit.setPlaceholderText("Enter API key")
        form.addRow("API key:", self.api_key_edit)

        llm_layout.addLayout(form)

        self.api_key_note = QLabel("", self.llm_group)
        self.api_key_note.setWordWrap(True)
        self.api_key_note.setStyleSheet("QLabel { color: #555; font-size: 10px; }")
        llm_layout.addWidget(self.api_key_note)

        self.clear_key_checkbox = QCheckBox(
            "Remove the saved API key", self.llm_group
        )
        self.clear_key_checkbox.toggled.connect(self._clear_key_toggled)
        llm_layout.addWidget(self.clear_key_checkbox)

        self.llm_status_label = QLabel("", self.llm_group)
        self.llm_status_label.setWordWrap(True)
        self.llm_status_label.setStyleSheet(
            "QLabel { color: #555; font-size: 10px; }"
        )
        llm_layout.addWidget(self.llm_status_label)
        layout.addWidget(self.llm_group)

        self.button_box = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save
            | QDialogButtonBox.StandardButton.Cancel,
            self,
        )
        self.save_button = self.button_box.button(
            QDialogButtonBox.StandardButton.Save
        )
        self.cancel_button = self.button_box.button(
            QDialogButtonBox.StandardButton.Cancel
        )
        if self.save_button is not None:
            self.save_button.setText("Save")
            self.save_button.setDefault(True)
        if self.cancel_button is not None:
            self.cancel_button.setText("Cancel")
        self.button_box.accepted.connect(self._save_clicked)
        self.button_box.rejected.connect(self._cancel_clicked)
        layout.addWidget(self.button_box)

    # -- open/close lifecycle ---------------------------------------------

    def open_dialog(self) -> None:
        self._set_busy(False)
        self._general_status_label.hide()
        self._last_error = ""
        notifications = bool(self._host.notifications_enabled)
        self._original_notifications = notifications
        self._set_checkbox(self.notifications_checkbox, notifications)
        self._refresh_autostart()
        self._reset_llm_state()
        self.show()
        self.raise_()
        self.activateWindow()

    def _refresh_autostart(self) -> None:
        state = None
        try:
            state = self._autostart.query_enabled()
        except Exception:
            state = None
        self._autostart_initial = state
        self._autostart_available = state is not None
        if state is None:
            self._set_checkbox(self.autostart_checkbox, False)
            self.autostart_checkbox.setEnabled(False)
            self.autostart_status_label.setText(
                "The Kestrel startup task is not available on this system."
            )
            self.autostart_status_label.show()
        else:
            self._set_checkbox(self.autostart_checkbox, bool(state))
            self.autostart_checkbox.setEnabled(True)
            self.autostart_status_label.hide()

    def _reset_llm_state(self) -> None:
        self._llm_loaded = False
        self._llm_baseline = None
        self._requests.clear()
        self._response_timer.stop()
        self._populate_provider(DEFAULT_PROVIDER)
        self.base_url_edit.setText(DEFAULT_PROVIDER.base_url)
        self.model_edit.clear()
        self.api_key_edit.clear()
        self._set_checkbox(self.clear_key_checkbox, False)
        self._api_key_configured = False
        self.api_key_edit.setEnabled(True)
        self._update_key_controls()
        self.llm_group.setEnabled(False)
        self.llm_status_label.setText("Loading LLM settings from the service…")
        if self._is_connected():
            self._request_settings_get()
        else:
            self.llm_status_label.setText(
                "Not connected to the sigmatch service. LLM settings cannot be "
                "loaded or changed right now."
            )

    def on_connection_changed(self, connected: bool) -> None:
        if not self.isVisible():
            return
        if connected:
            if not self._llm_loaded and not any(
                kind == "get" for kind in self._requests.values()
            ):
                self.llm_status_label.setText(
                    "Loading LLM settings from the service…"
                )
                self._request_settings_get()
        elif not self._busy:
            if not self._llm_loaded:
                self.llm_status_label.setText(
                    "Not connected to the sigmatch service. LLM settings "
                    "cannot be loaded or changed right now."
                )

    def hideEvent(self, event) -> None:
        self._response_timer.stop()
        self._requests.clear()
        self.api_key_edit.clear()
        self._set_busy(False)
        super().hideEvent(event)

    def _cancel_clicked(self) -> None:
        if self._busy:
            return
        self.reject()

    def reject(self) -> None:
        if self._busy:
            return
        # Notifications are previewed live while the dialog is open; restore
        # the original value when the user cancels or closes the window.
        if self.notifications_checkbox.isChecked() != self._original_notifications:
            self._set_checkbox(
                self.notifications_checkbox, self._original_notifications
            )
            self._host._set_notifications_enabled(self._original_notifications)
        super().reject()

    # -- general settings --------------------------------------------------

    def _notifications_toggled(self, checked: bool) -> None:
        self._host._set_notifications_enabled(bool(checked))

    def _clear_key_toggled(self, checked: bool) -> None:
        if checked:
            self.api_key_edit.clear()
        self.api_key_edit.setEnabled(not checked)
        self._update_key_controls()

    def _clear_current_key_marked(self) -> bool:
        return bool(
            self.clear_key_checkbox.isChecked()
            and not self.clear_key_checkbox.isHidden()
        )

    def _update_key_controls(self) -> None:
        has_key = bool(getattr(self, "_api_key_configured", False))
        self.clear_key_checkbox.setVisible(has_key)
        self.api_key_edit.setEnabled(not self.clear_key_checkbox.isChecked())
        if has_key:
            if not self._clear_current_key_marked():
                self.api_key_note.setText(
                    "A key is stored securely by the service. Leave the field "
                    "blank to keep it, or enter a new key to replace it."
                )
                self.api_key_edit.setPlaceholderText(
                    "Leave blank to keep the saved key"
                )
            else:
                self.api_key_note.setText(
                    "The saved API key will be removed when you save."
                )
                self.api_key_edit.setPlaceholderText("Saved key will be removed")
        else:
            self.api_key_note.setText(
                "The service does not have an API key stored. Local providers "
                "may not require one."
            )
            self.api_key_edit.setPlaceholderText("Enter API key (optional)")

    # -- LLM provider controls --------------------------------------------

    def _populate_provider(self, provider) -> None:
        target = next(
            (index for index, item in enumerate(PROVIDERS) if item.name == provider.name),
            0,
        )
        self.provider_combo.blockSignals(True)
        self.provider_combo.setCurrentIndex(target)
        self.provider_combo.blockSignals(False)
        self._update_provider_controls()

    def _current_provider(self):
        index = self.provider_combo.currentIndex()
        if 0 <= index < len(PROVIDERS):
            return PROVIDERS[index]
        return PROVIDERS[-1]

    def _provider_changed(self, _index: int) -> None:
        provider = self._current_provider()
        if not provider.custom:
            self.base_url_edit.setText(provider.base_url)
        self._update_provider_controls()

    def _update_provider_controls(self) -> None:
        provider = self._current_provider()
        self.base_url_edit.setReadOnly(not provider.custom)
        self.base_url_edit.setToolTip(
            ""
            if provider.custom
            else "Select 'Other / custom' to enter a custom base URL."
        )
        self.model_edit.setPlaceholderText(
            provider.model_placeholder or "Model name"
        )

    def _form_state(self) -> tuple[int, str, str, str, bool]:
        return (
            self.provider_combo.currentIndex(),
            self.base_url_edit.text().strip(),
            self.model_edit.text().strip(),
            self.api_key_edit.text().strip(),
            bool(self.clear_key_checkbox.isChecked()),
        )

    def _llm_dirty(self) -> bool:
        if not self._llm_loaded or self._llm_baseline is None:
            return False
        return self._form_state() != self._llm_baseline

    # -- service IPC -------------------------------------------------------

    def _is_connected(self) -> bool:
        checker = getattr(self._host, "_is_service_connected", None)
        if callable(checker):
            try:
                return bool(checker())
            except Exception:
                return False
        client = getattr(self._host, "_client", None)
        return bool(getattr(client, "connected", False))

    def _request_settings_get(self) -> None:
        rid = uuid.uuid4().hex
        requester = getattr(self._host, "request_settings_get", None)
        sent = False
        if callable(requester):
            sent = bool(requester(rid))
        if not sent:
            self.llm_group.setEnabled(False)
            self.llm_status_label.setText(
                "Not connected to the sigmatch service. LLM settings cannot be "
                "loaded or changed right now."
            )
            return
        self._requests[rid] = "get"
        self._response_timer.start()

    def _request_settings_save(
        self, base_url: str, model: str, api_key: str, clear_key: bool
    ) -> None:
        rid = uuid.uuid4().hex
        saver = getattr(self._host, "request_settings_save", None)
        sent = False
        if callable(saver):
            sent = bool(
                saver(
                    rid,
                    base_url=base_url,
                    model=model,
                    api_key=api_key,
                    clear_api_key=clear_key,
                )
            )
        if not sent:
            self._set_busy(False)
            self._last_error = (
                "Not connected to the sigmatch service. The LLM settings were "
                "not saved."
            )
            self.llm_status_label.setStyleSheet(
                "QLabel { color: #b00020; font-size: 10px; }"
            )
            self.llm_status_label.setText(self._last_error)
            return
        self._requests[rid] = "save"
        self._response_timer.start()

    def _request_timed_out(self) -> None:
        if not self._requests:
            return
        self._requests.clear()
        self._set_busy(False)
        self.llm_status_label.setStyleSheet(
            "QLabel { color: #b00020; font-size: 10px; }"
        )
        self.llm_status_label.setText(
            "The sigmatch service did not respond in time."
        )

    def handle_settings_response(self, payload: Mapping[str, Any]) -> None:
        request_id = str(payload.get("request_id") or "")
        kind = self._requests.pop(request_id, None)
        if kind is None:
            return
        if not any(value in {"get", "save"} for value in self._requests.values()):
            self._response_timer.stop()
        ok = bool(payload.get("ok"))
        if kind == "get":
            if ok:
                self._apply_public_settings(payload.get("settings"))
            else:
                self._show_llm_error(payload.get("error"))
        else:
            self._handle_save_response(ok, payload)

    def _apply_public_settings(self, settings: Any) -> None:
        source = settings if isinstance(settings, Mapping) else {}
        base_url = str(source.get("base_url") or "").strip()
        model = str(source.get("model") or "").strip()
        has_key = bool(source.get("api_key_configured"))
        self._api_key_configured = has_key
        self.api_key_edit.clear()
        self._set_checkbox(self.clear_key_checkbox, False)
        self.api_key_edit.setEnabled(True)
        matched = provider_for_base_url(base_url)
        if matched is not None:
            provider = matched
            display_url = matched.base_url
        elif base_url:
            provider = PROVIDERS[-1]
            display_url = base_url
        else:
            provider = DEFAULT_PROVIDER
            display_url = DEFAULT_PROVIDER.base_url
        self._populate_provider(provider)
        self.base_url_edit.setText(display_url)
        self.model_edit.setText(model)
        self._update_key_controls()
        self._llm_baseline = self._form_state()
        self._llm_loaded = True
        self.llm_group.setEnabled(True)
        self.llm_status_label.setStyleSheet(
            "QLabel { color: #555; font-size: 10px; }"
        )
        if has_key:
            self.llm_status_label.setText(
                "Loaded from the sigmatch service. An API key is stored securely."
            )
        else:
            self.llm_status_label.setText(
                "Loaded from the sigmatch service."
            )

    def _show_llm_error(self, error: Any) -> None:
        if isinstance(error, Mapping):
            title = str(error.get("title") or "LLM settings error")
            message = str(error.get("message") or "")
        else:
            title = "LLM settings error"
            message = ""
        self._last_error = f"{title}: {message}" if message else title
        self.llm_status_label.setStyleSheet(
            "QLabel { color: #b00020; font-size: 10px; }"
        )
        self.llm_status_label.setText(self._last_error)
        if not self._llm_loaded:
            self.llm_group.setEnabled(False)

    # -- save --------------------------------------------------------------

    def _validate_llm_form(self) -> str:
        base_url = self.base_url_edit.text().strip()
        model = self.model_edit.text().strip()
        if not _valid_base_url(base_url):
            return "Enter a valid http:// or https:// base URL."
        if not model:
            return "Enter a model name."
        return ""

    def _save_clicked(self) -> None:
        if self._busy:
            return
        self._general_status_label.hide()
        if self._llm_dirty():
            if not self._llm_loaded:
                return
            problem = self._validate_llm_form()
            if problem:
                self.llm_status_label.setStyleSheet(
                    "QLabel { color: #b00020; font-size: 10px; }"
                )
                self.llm_status_label.setText(problem)
                return
            base_url = self.base_url_edit.text().strip()
            model = self.model_edit.text().strip()
            key = self.api_key_edit.text().strip()
            clear_key = self._clear_current_key_marked()
            self._set_busy(True)
            self.llm_status_label.setStyleSheet(
                "QLabel { color: #555; font-size: 10px; }"
            )
            self.llm_status_label.setText("Saving LLM settings securely…")
            self._request_settings_save(base_url, model, key, clear_key)
            return
        self._complete_save()

    def _handle_save_response(self, ok: bool, payload: Mapping[str, Any]) -> None:
        self._set_busy(False)
        self.api_key_edit.clear()
        if not ok:
            self._show_llm_error(payload.get("error"))
            return
        self._apply_public_settings(payload.get("settings"))
        self._complete_save()

    def _complete_save(self) -> None:
        desired = bool(self.autostart_checkbox.isChecked())
        if (
            self._autostart_available
            and self._autostart_initial is not None
            and desired != self._autostart_initial
        ):
            try:
                self._autostart.set_enabled(desired)
            except AutostartError as exc:
                self._general_status_label.setText(str(exc))
                self._general_status_label.show()
                return
            except Exception as exc:
                self._general_status_label.setText(
                    f"Could not update the Windows startup task: {exc}"
                )
                self._general_status_label.show()
                return
            self._autostart_initial = desired
        notifications = bool(self.notifications_checkbox.isChecked())
        self._host._set_notifications_enabled(notifications)
        persist = getattr(self._host, "_persist_notifications", None)
        if callable(persist):
            try:
                persist(notifications)
            except Exception:
                pass
        self._original_notifications = notifications
        self.accept()

    def _set_busy(self, busy: bool) -> None:
        self._busy = bool(busy)
        if self.save_button is not None:
            self.save_button.setEnabled(not self._busy)
        if not self._busy:
            self._response_timer.stop()

    @staticmethod
    def _set_checkbox(checkbox: QCheckBox, checked: bool) -> None:
        checkbox.blockSignals(True)
        checkbox.setChecked(bool(checked))
        checkbox.blockSignals(False)

    @property
    def last_error(self) -> str:
        return self._last_error


__all__ = ["SettingsDialog"]
