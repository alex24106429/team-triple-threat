"""Windows service host tests.

Most service tests are pure Python.  The end-to-end SCM test is opt-in via
``SIGMATCH_RUN_SERVICE_TEST=1`` and requires an elevated shell.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from sigmatch.config import ServiceConfig
from sigmatch.windows_service import (
    _load_monitor_rules,
    _rule_warning_problem,
    is_sigmatch_service,
    run_service,
    service_state_name,
)

pytestmark = pytest.mark.skipif(
    sys.platform != "win32", reason="the Windows service is Windows-only"
)


def test_service_identity_guard(monkeypatch):
    monkeypatch.setattr(
        "sigmatch.windows_service.read_service_python_class",
        lambda name: "sigmatch.windows_service.SigmatchService",
    )
    assert is_sigmatch_service("sigmatch")

    monkeypatch.setattr(
        "sigmatch.windows_service.read_service_python_class",
        lambda name: "SomeOther.Service",
    )
    assert not is_sigmatch_service("sigmatch")

    monkeypatch.setattr(
        "sigmatch.windows_service.read_service_python_class",
        lambda name: None,
    )
    assert not is_sigmatch_service("sigmatch")


def test_service_state_names():
    assert service_state_name(None) == "NOT INSTALLED"
    assert service_state_name(4) == "RUNNING"


def test_rule_warning_problem_reports_compile_errors():
    from sigmatch.rules import LoadResult, RuleError

    result = LoadResult(rules=[], files_scanned=2, duplicates=1)
    result.errors.append(RuleError("bad.yml", "invalid condition"))
    problem = _rule_warning_problem(result)
    assert problem is not None
    assert problem["title"] == "Rules loaded with warnings."
    assert "bad.yml" in problem["details"]
    assert "duplicate rule id" in problem["message"]


def test_load_monitor_rules_publishes_progress(tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "rule.yml").write_text(
        """title: Service Rule
id: 33333333-3333-3333-3333-333333333333
status: test
level: high
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\cmd.exe'
  condition: selection
""",
        encoding="utf-8",
    )
    config = ServiceConfig(rules=[str(rules)], json_out="", event_log=False, log_file="")

    class FakeIpc:
        def __init__(self):
            self.progress = []

        def publish_progress(self, stage, current, total, path=""):
            self.progress.append((stage, current, total, path))

    ipc = FakeIpc()
    ruleset, result, paths = _load_monitor_rules(config, logging.getLogger("test"), ipc)
    assert len(ruleset) == 1
    assert result.files_scanned == 1
    assert paths == [str(rules)]
    assert any(stage == "loading" for stage, *_ in ipc.progress)


def test_run_service_publishes_an_error_and_exits_in_foreground(monkeypatch):
    class FakeSource:
        def start(self, on_subscribe=None):
            pass

        def close(self):
            pass

        def __iter__(self):
            return iter(())

    class FakePipe:
        def __init__(self, **kwargs):
            self.hello = []
            self.status = []
            self.connected = False
            self.bind_error = ""

        def start(self):
            pass

        def publish_hello(self, state, **fields):
            self.hello.append((state, fields))

        def publish_status(self, state, **fields):
            self.status.append((state, fields))

        def publish_progress(self, stage, current, total, path=""):
            pass

        def publish_event(self, event, rules):
            pass

        def close(self):
            pass

    pipe = FakePipe()
    monkeypatch.setattr(
        "sigmatch.windows_service.PipeServer", lambda **kwargs: pipe
    )
    monkeypatch.setattr(
        "sigmatch.windows_service.EtwSource", lambda *args, **kwargs: FakeSource()
    )

    def fail_load(*args, **kwargs):
        from sigmatch.config import ServiceStartupError

        raise ServiceStartupError("no rules")

    monkeypatch.setattr(
        "sigmatch.windows_service._load_monitor_rules", fail_load
    )
    config = ServiceConfig(
        rules=["C:/rules"],
        json_out="",
        event_log=False,
        log_file="",
    )
    code = run_service(
        config,
        threading.Event(),
        logging.getLogger("test"),
        foreground=True,
    )
    assert code == 1
    assert any(state == "error" for state, _ in pipe.hello)
    assert pipe.hello[-1][1]["error"]["message"]


def test_run_service_auto_retries_without_gui(monkeypatch):
    from sigmatch.rules import LoadResult, RuleSet

    class FakeSource:
        def start(self, on_subscribe=None):
            pass

        def close(self):
            pass

        def __iter__(self):
            return iter(())

    class FakePipe:
        def __init__(self, **kwargs):
            self.hello = []
            self.connected = False
            self.bind_error = ""

        def start(self):
            pass

        def publish_hello(self, state, **fields):
            self.hello.append((state, fields))

        def publish_status(self, state, **fields):
            pass

        def publish_progress(self, stage, current, total, path=""):
            pass

        def publish_event(self, event, rules):
            pass

        def close(self):
            pass

    monkeypatch.setattr(
        "sigmatch.windows_service.PipeServer", lambda **kwargs: FakePipe()
    )
    monkeypatch.setattr(
        "sigmatch.windows_service.EtwSource", lambda *args, **kwargs: FakeSource()
    )
    monkeypatch.setattr(
        "sigmatch.windows_service.SERVICE_RETRY_INITIAL_DELAY", 0.05
    )
    monkeypatch.setattr(
        "sigmatch.windows_service.SERVICE_RETRY_MAX_DELAY", 0.05
    )

    stop = threading.Event()
    calls = []

    def load(config, logger, ipc=None):
        calls.append(1)
        if len(calls) == 1:
            from sigmatch.config import ServiceStartupError

            raise ServiceStartupError("transient")
        stop.set()
        return RuleSet([]), LoadResult(), []

    monkeypatch.setattr("sigmatch.windows_service._load_monitor_rules", load)
    config = ServiceConfig(
        rules=["C:/rules"], json_out="", event_log=False, log_file=""
    )
    code = run_service(
        config,
        stop,
        logging.getLogger("test"),
        foreground=False,
    )
    assert code == 0
    assert len(calls) == 2


def test_run_foreground_preserves_hardened_gui_policy(monkeypatch, tmp_path):
    import sigmatch.windows_service as service

    gui = tmp_path / "sigmatch-gui.exe"
    config = ServiceConfig(
        rules=["C:/rules"],
        json_out="",
        event_log=False,
        log_file="",
        allowed_gui_exe=str(gui),
        allow_dev_gui=False,
        gui_verify_signature=False,
    )
    monkeypatch.setattr(service, "_require_windows_service_support", lambda: None)
    monkeypatch.setattr(service, "_require_admin", lambda: None)
    monkeypatch.setattr(service, "load_service_config", lambda *a, **k: config)
    captured = {}

    def fake_run(cfg, stop_event, logger, **kwargs):
        captured["config"] = cfg
        return 0

    monkeypatch.setattr(service, "run_service", fake_run)
    code = service.run_foreground(tmp_path / "service.json", "test")
    assert code == 0
    assert captured["config"].allowed_gui_exe == str(gui)
    assert captured["config"].allow_dev_gui is False


def _integration_enabled() -> bool:
    return os.environ.get("SIGMATCH_RUN_SERVICE_TEST") == "1"


@pytest.mark.skipif(
    not _integration_enabled(),
    reason="set SIGMATCH_RUN_SERVICE_TEST=1 to install a temporary Windows service",
)
def test_windows_service_end_to_end(tmp_path):
    """Install, start, alert, restart and remove a temporary service."""

    from sigmatch.windows_service import is_admin, service_exists

    if not is_admin():
        pytest.skip("service integration test requires administrator rights")

    service_name = f"sigmatch-test-{os.getpid()}"
    rules = Path(__file__).resolve().parent / "live_rules"
    alerts = tmp_path / "alerts.jsonl"
    log = tmp_path / "service.log"
    config = tmp_path / "service.json"
    base = [
        sys.executable,
        "-m",
        "sigmatch",
        "service",
    ]
    common = ["--service-name", service_name]
    try:
        install = subprocess.run(
            [
                *base,
                "install",
                *common,
                "--no-start",
                "--config",
                str(config),
                "--rules",
                str(rules),
                "--json-out",
                str(alerts),
                "--log-file",
                str(log),
                "--allow-dev-gui",
                "--startup",
                "manual",
            ],
            cwd=Path(__file__).resolve().parents[1],
            text=True,
            capture_output=True,
            timeout=120,
        )
        assert install.returncode == 0, install.stdout + install.stderr
        assert service_exists(service_name)

        start = subprocess.run(
            [*base, "start", *common],
            text=True,
            capture_output=True,
            timeout=60,
        )
        assert start.returncode == 0, start.stdout + start.stderr

        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if log.is_file() and "Monitoring" in log.read_text(encoding="utf-8"):
                break
            time.sleep(0.25)
        else:
            pytest.fail("service did not start monitoring")

        marker = tmp_path / "sigmatch_live_marker_service.txt"
        marker.write_text("sigmatch_live_marker", encoding="utf-8")
        subprocess.run(
            ["cmd.exe", "/c", "echo", "sigmatch_live_marker"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=30,
        )
        deadline = time.monotonic() + 20
        payloads = []
        while time.monotonic() < deadline:
            if alerts.is_file() and alerts.stat().st_size > 0:
                payloads = [
                    json.loads(line)
                    for line in alerts.read_text(encoding="utf-8").splitlines()
                    if line.strip()
                ]
                if any(
                    item["rule"]["id"]
                    in {
                        "10000000-0000-0000-0000-000000000001",
                        "10000000-0000-0000-0000-000000000002",
                    }
                    for item in payloads
                ):
                    break
            time.sleep(0.25)
        else:
            pytest.fail("service did not write a process-create or file-create alert")

        assert any(
            item["rule"]["id"]
            in {
                "10000000-0000-0000-0000-000000000001",
                "10000000-0000-0000-0000-000000000002",
            }
            for item in payloads
        )

        restart = subprocess.run(
            [*base, "restart", *common],
            text=True,
            capture_output=True,
            timeout=60,
        )
        assert restart.returncode == 0, restart.stdout + restart.stderr

        status = subprocess.run(
            [*base, "status", *common],
            text=True,
            capture_output=True,
            timeout=30,
        )
        assert status.returncode == 0
        assert "RUNNING" in status.stdout
    finally:
        subprocess.run(
            [*base, "stop", *common],
            text=True,
            capture_output=True,
            timeout=60,
        )
        subprocess.run(
            [*base, "uninstall", *common, "--remove-data"],
            text=True,
            capture_output=True,
            timeout=60,
        )
    assert not service_exists(service_name)
