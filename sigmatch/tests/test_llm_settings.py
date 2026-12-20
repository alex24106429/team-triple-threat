"""Tests for secure service-owned LLM settings storage."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from sigmatch.llm_settings import (
    LLMSettings,
    LLMSettingsError,
    LLMSettingsStore,
    default_llm_settings_path,
    normalize_api_key,
    normalize_base_url,
    normalize_model,
)


class FakeProtector:
    scheme = "fake-xor"

    @staticmethod
    def _xor(data: bytes) -> bytes:
        return b"F1:" + bytes(byte ^ 0x5A for byte in data)

    def protect(self, data: bytes) -> bytes:
        return self._xor(data)

    def unprotect(self, data: bytes) -> bytes:
        if not data.startswith(b"F1:"):
            raise ValueError("bad fake ciphertext")
        return bytes(byte ^ 0x5A for byte in data[3:])


def _store(tmp_path: Path, name: str = "llm.json") -> LLMSettingsStore:
    return LLMSettingsStore(tmp_path / name, protector=FakeProtector())


def test_url_model_and_key_validation():
    assert normalize_base_url(" https://api.openai.com/v1/ ") == (
        "https://api.openai.com/v1"
    )
    assert normalize_base_url("http://localhost:11434/v1/") == (
        "http://localhost:11434/v1"
    )
    for bad in (
        "",
        "api.openai.com/v1",
        "ftp://example.test/v1",
        "https://",
        "https://user:pass@example.test/v1",
        "https://example.test/v1#fragment",
        "https://example.test/v1\nX",
    ):
        with pytest.raises(LLMSettingsError):
            normalize_base_url(bad)
    assert normalize_model("  gpt-6-luna ") == "gpt-6-luna"
    with pytest.raises(LLMSettingsError):
        normalize_model("")
    with pytest.raises(LLMSettingsError):
        normalize_model("model\nX")
    assert normalize_api_key("  sk-test  ") == "sk-test"
    assert normalize_api_key("") == ""
    with pytest.raises(LLMSettingsError):
        normalize_api_key("sk-test\r\nInjected")
    with pytest.raises(LLMSettingsError):
        normalize_api_key("x" * 9000)


def test_store_roundtrip_encrypts_all_fields_and_hides_key_in_public(tmp_path):
    store = _store(tmp_path)
    assert store.load() == LLMSettings()
    assert store.public() == {
        "base_url": "",
        "model": "",
        "api_key_configured": False,
    }

    public = store.update(
        {
            "base_url": "https://api.openai.com/v1/",
            "model": "gpt-6-luna",
            "api_key": "sk-super-secret",
        }
    )
    assert public == {
        "base_url": "https://api.openai.com/v1",
        "model": "gpt-6-luna",
        "api_key_configured": True,
    }
    assert "api_key" not in public
    assert "sk-super-secret" not in repr(public)

    internal = store.load()
    assert internal.base_url == "https://api.openai.com/v1"
    assert internal.model == "gpt-6-luna"
    assert internal.api_key == "sk-super-secret"
    assert "sk-super-secret" not in repr(internal)

    raw = store.path.read_text(encoding="utf-8")
    assert "sk-super-secret" not in raw
    assert "gpt-6-luna" not in raw
    assert "api.openai.com" not in raw
    assert FakeProtector.scheme in raw


def test_update_keeps_replaces_and_clears_api_key(tmp_path):
    store = _store(tmp_path)
    store.update(
        {
            "base_url": "https://api.openai.com/v1",
            "model": "model-a",
            "api_key": "sk-first",
        }
    )

    # Omitted/blank key keeps the stored secret.
    public = store.update(
        {
            "base_url": "https://api.openai.com/v1",
            "model": "model-b",
        }
    )
    assert public["api_key_configured"] is True
    assert store.load().api_key == "sk-first"
    public = store.update(
        {
            "base_url": "https://api.openai.com/v1",
            "model": "model-b",
            "api_key": "   ",
        }
    )
    assert public["api_key_configured"] is True
    assert store.load().api_key == "sk-first"

    # Non-empty key replaces the old one.
    store.update(
        {
            "base_url": "https://api.openai.com/v1",
            "model": "model-b",
            "api_key": "sk-second",
        }
    )
    assert store.load().api_key == "sk-second"

    # Explicit clear removes it.
    public = store.update(
        {
            "base_url": "https://api.openai.com/v1",
            "model": "model-b",
            "clear_api_key": True,
        }
    )
    assert public["api_key_configured"] is False
    assert store.load().api_key == ""


def test_corrupted_or_tampered_store_is_rejected(tmp_path):
    store = _store(tmp_path)
    store.update(
        {
            "base_url": "https://api.openai.com/v1",
            "model": "gpt-6-luna",
            "api_key": "sk-secret",
        }
    )
    store.path.write_text("not json", encoding="utf-8")
    with pytest.raises(LLMSettingsError):
        store.load()
    store.path.write_text(
        '{"version": 1, "protection": "fake-xor", "payload": "!!!"}',
        encoding="utf-8",
    )
    with pytest.raises(LLMSettingsError):
        store.load()
    store.path.write_text(
        '{"version": 1, "protection": "dpapi", "payload": "AAAA"}',
        encoding="utf-8",
    )
    with pytest.raises(LLMSettingsError):
        store.load()


def test_default_paths_are_service_scoped():
    assert default_llm_settings_path().name == "llm.json"
    assert default_llm_settings_path("sigmatch").name == "llm.json"
    assert default_llm_settings_path("sigmatch-run").name == "llm.json"
    assert default_llm_settings_path("custom-name").name == "llm-custom-name.json"


@pytest.mark.skipif(sys.platform != "win32", reason="Windows DPAPI is Windows-only")
def test_windows_dpapi_store_roundtrip_and_ciphertext(tmp_path):
    store = LLMSettingsStore(tmp_path / "secure" / "llm.json")
    first = store.update(
        {
            "base_url": "https://openrouter.ai/api/v1",
            "model": "openai/gpt-6-luna",
            "api_key": "sk-dpapi-secret-123",
        }
    )
    assert first["api_key_configured"] is True
    raw_first = store.path.read_text(encoding="utf-8")
    assert "sk-dpapi-secret-123" not in raw_first
    assert "openrouter.ai" not in raw_first
    assert '"protection": "dpapi"' in raw_first
    assert store.load().api_key == "sk-dpapi-secret-123"

    # DPAPI uses fresh randomness, so saving the same value changes the blob.
    store.update(
        {
            "base_url": "https://openrouter.ai/api/v1",
            "model": "openai/gpt-6-luna",
            "api_key": "sk-dpapi-secret-123",
        }
    )
    raw_second = store.path.read_text(encoding="utf-8")
    assert raw_second != raw_first
    assert store.load().api_key == "sk-dpapi-secret-123"
