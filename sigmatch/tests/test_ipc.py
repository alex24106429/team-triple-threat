"""Tests for IPC framing, message builders and backpressure."""

from __future__ import annotations

import ctypes
import logging
import sys
import time
import uuid
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from sigmatch.events import event_from_etw
from sigmatch.ipc import (
    DEFAULT_PIPE_NAME,
    FILE_FLAG_FIRST_PIPE_INSTANCE,
    PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_SECURITY_DESCRIPTOR,
    BoundedEventQueue,
    MessageBuffer,
    NullPublisher,
    PipeServer,
    encode_message,
    event_payload,
    hello_payload,
    is_retry_message,
    is_settings_get_message,
    is_settings_set_message,
    problem_payload,
    progress_payload,
    rule_payload,
    settings_response_payload,
    status_payload,
)

TS = datetime(2026, 12, 4, 12, 0, 0, 123456, tzinfo=timezone.utc)


def _is_admin() -> bool:
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False




def _event():
    return event_from_etw(1, {"Image": r"C:\Windows\System32\cmd.exe"}, TS)


def _rule(level: str = "high"):
    return SimpleNamespace(
        title="IPC Test Rule",
        id="11111111-1111-1111-1111-111111111111",
        level=level,
        status="test",
        category="process_creation",
        description="test",
        tags=("attack.execution",),
        references=("https://example.test",),
        path=r"C:\rules\test.yml",
    )


def test_encode_and_message_buffer_handles_partial_lines():
    first = encode_message({"type": "hello", "state": "running"})
    second = encode_message({"type": "event", "event": {"EventID": 1}})
    buffer = MessageBuffer()
    assert buffer.feed(first[:5]) == []
    assert buffer.feed(first[5:] + second[:3]) == [
        {"type": "hello", "state": "running"}
    ]
    assert buffer.feed(second[3:]) == [
        {"type": "event", "event": {"EventID": 1}}
    ]


def test_message_buffer_skips_malformed_and_oversized_lines():
    buffer = MessageBuffer(max_buffer=8)
    assert buffer.feed(b"not-json\n") == []
    assert buffer.dropped == 1
    assert buffer.feed(b"{\"type\":\"hello\"}\n") == [{"type": "hello"}]
    assert buffer.feed(b"x" * 2000) == []
    assert buffer.dropped >= 2


def test_rule_and_event_payloads_include_display_metadata():
    rule = _rule()
    payload = rule_payload(rule)
    assert payload["title"] == "IPC Test Rule"
    assert payload["category"] == "process_creation"
    assert payload["tags"] == ["attack.execution"]

    message = event_payload(_event(), [rule])
    assert message["type"] == "event"
    assert message["event"]["EventID"] == 1
    assert message["rules"][0]["id"] == rule.id


def test_control_payloads():
    assert hello_payload("running", rules_count=3) == {
        "type": "hello",
        "state": "running",
        "rules_count": 3,
    }
    assert status_payload("error", error={"title": "x"}) == {
        "type": "status",
        "state": "error",
        "error": {"title": "x"},
    }
    assert progress_payload("loading", 1, 2, "a.yml") == {
        "type": "progress",
        "stage": "loading",
        "current": 1,
        "total": 2,
        "path": "a.yml",
    }
    assert problem_payload(SimpleNamespace(title="t", message="m", details="d")) == {
        "title": "t",
        "message": "m",
        "details": "d",
    }
    assert is_retry_message({"type": "retry"})
    assert not is_retry_message({"type": "event"})


def test_bounded_queue_drops_oldest_unmatched_events_first():
    queue = BoundedEventQueue(maxlen=3)
    queue.put({"type": "event", "rules": [], "n": 1})
    queue.put({"type": "event", "rules": [{"id": "a"}], "n": 2})
    queue.put({"type": "status", "state": "running"})
    queue.put({"type": "event", "rules": [], "n": 4})
    assert [item.get("n") for item in queue.snapshot()] == [2, None, 4]
    assert queue.dropped == 1


def test_bounded_queue_drops_oldest_match_when_only_matches_are_queued():
    queue = BoundedEventQueue(maxlen=2)
    queue.put({"type": "event", "rules": [{"id": "a"}], "n": 1})
    queue.put({"type": "event", "rules": [{"id": "b"}], "n": 2})
    queue.put({"type": "event", "rules": [{"id": "c"}], "n": 3})
    assert [item.get("n") for item in queue.snapshot()] == [2, 3]
    assert queue.dropped == 1


def test_bounded_queue_get_and_clear():
    queue = BoundedEventQueue(maxlen=4)
    queue.put({"type": "hello"})
    assert queue.get(timeout=0.01) == {"type": "hello"}
    assert queue.get(timeout=0.01) is None
    queue.put({"type": "hello"})
    queue.clear()
    assert len(queue) == 0


def test_null_publisher_is_a_noop():
    publisher = NullPublisher()
    publisher.publish_hello("running")
    publisher.publish_status("running")
    publisher.publish_progress("loading", 1, 2)
    publisher.publish_event(_event(), [_rule()])
    publisher.close()
    assert publisher.connected is False


def test_pipe_security_constants_are_hardened():
    assert DEFAULT_PIPE_NAME == r"\\.\pipe\sigmatch"
    assert PIPE_REJECT_REMOTE_CLIENTS == 0x00000008
    assert FILE_FLAG_FIRST_PIPE_INSTANCE == 0x00080000
    assert "D:P(A;;GA;;;SY)(A;;GA;;;BA)" in PIPE_SECURITY_DESCRIPTOR
    assert "S:(ML;;NRNW;;;HI)" in PIPE_SECURITY_DESCRIPTOR


def test_pipe_server_disabled_never_serializes_or_binds(tmp_path):
    server = PipeServer(
        pipe_name=r"\\.\pipe\sigmatch-disabled-test",
        allow_dev_gui=True,
        token_path=tmp_path / "gui.secret",
        enabled=False,
    )
    server.start()
    assert not server.connected
    server.publish_event(_event(), [_rule()])
    server.publish_status("running")
    server.close()


def test_pipe_server_tracks_totals_for_late_clients(tmp_path):
    server = PipeServer(enabled=False)
    server.publish_event(_event(), [_rule()])
    server.publish_event(_event(), [])
    assert server._hello["total_events"] == 2
    assert server._hello["total_matches"] == 1


@pytest.mark.skipif(
    sys.platform == "win32" and not _is_admin(),
    reason="the hardened token file ACL requires administrator rights on Windows",
)
def test_create_token_file_regenerates_and_removes(tmp_path):
    from sigmatch.ipc import create_token_file

    token_path = tmp_path / "sub" / "gui.secret"
    first, first_path = create_token_file(token_path, logging.getLogger("ipc-test"))
    second, second_path = create_token_file(token_path, logging.getLogger("ipc-test"))
    assert first_path == second_path == token_path
    assert first != second
    assert token_path.read_text(encoding="ascii").strip() == second
    token_path.unlink()
    assert not token_path.exists()


@pytest.mark.skipif(
    sys.platform != "win32" or not _is_admin(),
    reason="named-pipe creation with the hardened DACL requires administrator rights",
)
def test_windows_pipe_server_binds_with_hardened_descriptor(tmp_path):
    from sigmatch.ipc import PipeServer

    token_path = tmp_path / "sub" / "gui.secret"
    server = PipeServer(
        pipe_name=r"\\.\pipe\sigmatch-ipc-" + uuid.uuid4().hex,
        allow_dev_gui=True,
        token_path=token_path,
        logger=logging.getLogger("ipc-test"),
    )
    server.start()
    try:
        assert token_path.exists()
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and not server._threads:
            time.sleep(0.02)
        time.sleep(0.2)
        assert server._threads
        assert server.bind_error == ""
    finally:
        server.close()
    assert not token_path.exists()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows security descriptor")
def test_windows_security_attributes_can_be_created():
    from sigmatch.ipc import _security_attributes

    attributes, descriptor = _security_attributes()
    try:
        assert descriptor
        assert attributes.nLength > 0
        assert attributes.lpSecurityDescriptor
    finally:
        import ctypes

        ctypes.windll.kernel32.LocalFree(descriptor)


def test_settings_message_helpers_and_response_strips_credentials():
    assert is_settings_get_message({"type": "settings_get"})
    assert not is_settings_get_message({"type": "settings_set"})
    assert is_settings_set_message({"type": "settings_set"})
    payload = settings_response_payload(
        "req-1",
        ok=True,
        settings={
            "base_url": "https://api.openai.com/v1",
            "model": "gpt-6-luna",
            "api_key_configured": True,
            "api_key": "sk-must-not-leave-service",
            "clear_api_key": True,
        },
    )
    assert payload == {
        "type": "settings",
        "request_id": "req-1",
        "ok": True,
        "settings": {
            "base_url": "https://api.openai.com/v1",
            "model": "gpt-6-luna",
            "api_key_configured": True,
        },
    }
    assert "sk-must-not-leave-service" not in str(payload)
    error = settings_response_payload(
        "req-2",
        ok=False,
        error={"title": "Cannot save", "message": "Base URL is required."},
    )
    assert error == {
        "type": "settings",
        "request_id": "req-2",
        "ok": False,
        "error": {
            "title": "Cannot save",
            "message": "Base URL is required.",
        },
    }


def test_pipe_server_dispatches_settings_without_echoing_secrets():
    stored = {
        "base_url": "https://api.openai.com/v1",
        "model": "gpt-6-luna",
        "api_key_configured": True,
    }
    received = []

    def on_get():
        # Even a buggy callback returning a secret must be sanitised.
        return {**stored, "api_key": "sk-get-secret"}

    def on_set(values):
        received.append(dict(values))
        return {**stored, "api_key": "sk-set-secret"}

    server = PipeServer(enabled=False)
    server.on_settings_get = on_get
    server.on_settings_set = on_set
    server._handle_client_message({"type": "settings_get", "request_id": "g1"})
    response = server._queue.get(timeout=0.1)
    assert response is not None
    assert response["ok"] is True
    assert response["request_id"] == "g1"
    assert response["settings"] == stored
    assert "sk-get-secret" not in str(response)
    assert "api_key" not in response["settings"]

    server._handle_client_message(
        {
            "type": "settings_set",
            "request_id": "s1",
            "settings": {
                "base_url": "https://api.openai.com/v1",
                "model": "gpt-6-luna",
                "api_key": "sk-incoming",
            },
        }
    )
    response = server._queue.get(timeout=0.1)
    assert received[-1]["api_key"] == "sk-incoming"
    assert response["ok"] is True
    assert response["settings"] == stored
    assert "sk-set-secret" not in str(response)
    assert "sk-incoming" not in str(response)


def test_pipe_server_settings_errors_are_safe():
    server = PipeServer(enabled=False)
    server._handle_client_message({"type": "settings_get", "request_id": "missing"})
    response = server._queue.get(timeout=0.1)
    assert response is not None
    assert response["ok"] is False
    assert "does not expose" in response["error"]["message"]

    server.on_settings_set = lambda values: (_ for _ in ()).throw(
        ValueError("Model is required.")
    )
    server._handle_client_message(
        {
            "type": "settings_set",
            "request_id": "bad",
            "settings": {"base_url": "https://api.openai.com/v1", "model": ""},
        }
    )
    response = server._queue.get(timeout=0.1)
    assert response is not None
    assert response["ok"] is False
    assert response["error"]["message"] == "Model is required."

    def unexpected(values):
        raise RuntimeError("internal detail with sk-secret")

    server.on_settings_set = unexpected
    server._handle_client_message(
        {
            "type": "settings_set",
            "request_id": "boom",
            "settings": {"base_url": "https://api.openai.com/v1", "model": "m"},
        }
    )
    response = server._queue.get(timeout=0.1)
    assert response is not None
    assert response["ok"] is False
    assert "sk-secret" not in str(response)
    assert "internal detail" not in str(response)
