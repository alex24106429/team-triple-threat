"""Cross-platform tests for service configuration and pipe policy."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from sigmatch.config import (
    ServiceConfig,
    ServiceConfigError,
    build_service_config,
    default_alerts_path,
    default_log_path,
    default_service_config,
    load_service_config,
    normalize_config_paths,
    service_config_path,
    write_service_config,
)
from sigmatch.ipc import DEFAULT_PIPE_NAME


def test_service_config_roundtrip_and_relative_paths(tmp_path):
    config_path = tmp_path / "service.json"
    data = {
        "rules": ["rules"],
        "json_out": "alerts.jsonl",
        "log_file": "service.log",
        "event_source": "sigmatch-test",
        "pipe_name": r"\\.\pipe\sigmatch-test",
        "pipe_queue_size": 123,
        "pipe_max_instances": 2,
        "allowed_gui_exe": str(tmp_path / "sigmatch-gui.exe"),
        "gui_verify_signature": False,
        "allow_dev_gui": True,
        "gui_token_path": "gui.secret",
    }
    config = ServiceConfig.from_dict(data, base=tmp_path, service_name="sigmatch-test")
    assert Path(config.rules[0]) == tmp_path / "rules"
    assert Path(config.json_out) == tmp_path / "alerts.jsonl"
    assert Path(config.log_file) == tmp_path / "service.log"
    assert config.event_source == "sigmatch-test"
    assert config.pipe_name == r"\\.\pipe\sigmatch-test"
    assert config.pipe_queue_size == 123
    assert config.pipe_max_instances == 2
    assert Path(config.allowed_gui_exe) == tmp_path / "sigmatch-gui.exe"
    assert config.gui_verify_signature is False
    assert config.allow_dev_gui is True
    assert Path(config.gui_token_path) == tmp_path / "gui.secret"

    write_service_config(config_path, config)
    loaded = load_service_config(config_path, "sigmatch-test")
    assert loaded == config


def test_service_config_defaults_include_pipe_and_gui_policy(tmp_path):
    config = default_service_config("sigmatch-test")
    assert config.pipe_name == DEFAULT_PIPE_NAME
    assert config.pipe_queue_size == 2000
    assert config.pipe_max_instances == 4
    assert config.allowed_gui_exe == ""
    assert config.allow_dev_gui is False
    assert config.gui_token_path.endswith("gui-sigmatch-test.secret")


def test_service_config_rejects_bad_values(tmp_path):
    with pytest.raises(ServiceConfigError):
        ServiceConfig.from_dict({"min_level": "very-high"}, base=tmp_path)
    with pytest.raises(ServiceConfigError):
        ServiceConfig.from_dict({"max_events": 0}, base=tmp_path)
    with pytest.raises(ServiceConfigError):
        ServiceConfig.from_dict({"pipe_queue_size": 0}, base=tmp_path)
    with pytest.raises(ServiceConfigError):
        ServiceConfig.from_dict({"pipe_max_instances": 300}, base=tmp_path)
    resolved = ServiceConfig.from_dict({"allowed_gui_exe": "relative.exe"}, base=tmp_path)
    assert Path(resolved.allowed_gui_exe) == tmp_path / "relative.exe"
    with pytest.raises(ServiceConfigError):
        ServiceConfig.from_dict(
            {"gui_thumbprint": "ABC", "gui_verify_signature": False},
            base=tmp_path,
        )


def test_default_paths_are_machine_wide():
    assert service_config_path().name == "service.json"
    assert default_alerts_path().name == "alerts.jsonl"
    assert default_log_path().name == "service.log"
    assert "sigmatch" in str(service_config_path())
    assert service_config_path("my-svc").name == "service-my-svc.json"
    assert default_alerts_path("my-svc").name == "alerts-my-svc.jsonl"
    assert default_log_path("my-svc").name == "service-my-svc.log"


def test_normalize_config_paths_resolves_gui_paths(tmp_path):
    config = ServiceConfig(
        rules=["rules"],
        json_out="alerts.jsonl",
        log_file="service.log",
        allowed_gui_exe="bin/sigmatch-gui.exe",
        gui_token_path="gui.secret",
    )
    normalize_config_paths(config, base=tmp_path)
    assert Path(config.rules[0]).is_absolute()
    assert Path(config.json_out).is_absolute()
    assert Path(config.log_file).is_absolute()
    assert Path(config.allowed_gui_exe).is_absolute()
    assert Path(config.gui_token_path).is_absolute()


def test_build_service_config_uses_absolute_paths_and_pipe_policy(tmp_path, monkeypatch):
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "rule.yml").write_text(
        """title: Service rule
id: 22222222-2222-2222-2222-222222222222
status: test
level: high
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\\\cmd.exe'
  condition: selection
""",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    args = SimpleNamespace(
        rules=[[str(rules)]],
        all_rule_sets=False,
        min_level=None,
        status=None,
        json_out="alerts.jsonl",
        no_event_log=False,
        log_file="service.log",
        log_level="INFO",
        max_events=None,
        channel="Microsoft-Windows-Sysmon/Operational",
        pipe_name=r"\\.\pipe\sigmatch-test",
        allowed_gui_exe=str(tmp_path / "sigmatch-gui.exe"),
        gui_thumbprint="ABC123",
        no_gui_signature_check=False,
        allow_dev_gui=True,
        gui_token_path=str(tmp_path / "gui.secret"),
    )
    config = build_service_config(args, "sigmatch-test")
    assert Path(config.rules[0]).is_absolute()
    assert Path(config.json_out).is_absolute()
    assert Path(config.log_file).is_absolute()
    assert Path(config.allowed_gui_exe).is_absolute()
    assert Path(config.gui_token_path).is_absolute()
    assert config.pipe_name == r"\\.\pipe\sigmatch-test"
    assert config.gui_thumbprint == "ABC123"
    assert config.allow_dev_gui is True
