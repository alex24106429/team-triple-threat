"""Offline Phase 4A tests for reproducibility metadata, provisional adapter,
prompt-injection pair analysis, credential scrubbing, and live-split guards.

All tests in this module use mocked/fake in-process callables only.  They verify
adapter, evaluator, metadata, and export mechanics and do NOT measure real AI
triage quality or invoke any external network/LLM API.
"""

from __future__ import annotations

import ast
import copy
import json
import threading
import time
from pathlib import Path
from typing import Any, Mapping

import pytest

from benchmarks.dashboard import export as export_mod
from benchmarks.dashboard.registry import (
    AI_TRIAGE_ID,
    SIGMA_ONLY_ID,
    PredictorEntry,
    default_registry,
)
from benchmarks.dashboard.service import (
    BENCHMARKS_DIR,
    DEFAULT_DATASET,
    DashboardError,
    execute_run,
)
from benchmarks.triage_benchmark import (
    AdapterPolicy,
    EXECUTION_MODE_LIVE_PROVIDER,
    EXECUTION_MODE_MOCKED_INTEGRATION,
    EXECUTION_MODE_OFFLINE_BASELINE,
    ISOLATION_INJECTED_READ_ONLY_FIXTURE,
    LiveEvaluationApproval,
    LiveEvaluationGuardError,
    PROVISIONAL_CONTRACT_STATUS,
    ProviderFailureError,
    ProvisionalAgentAdapter,
    ReadOnlyCaseEvidence,
    RunMetadata,
    SigmaOnlyBaseline,
    TIMEOUT_ENFORCEMENT_NOTE,
    TransientProviderError,
    TriageResult,
    cli,
    evaluate_cases,
    fingerprint_dataset_file,
    format_text_report,
    load_dataset,
    sanitize_error_message,
    sanitize_run_metadata,
)
from benchmarks.triage_benchmark.schema import FORBIDDEN_INPUT_KEYS, validate_case


def _reviewed_dataset_copy(tmp_path: Path, name: str = "reviewed.jsonl") -> tuple[Path, str]:
    lines = [
        ln
        for ln in DEFAULT_DATASET.read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    out = []
    for line in lines:
        obj = json.loads(line)
        obj["ground_truth"]["review_status"] = "reviewed"
        out.append(json.dumps(obj))
    path = tmp_path / name
    path.write_text("\n".join(out) + "\n", encoding="utf-8")
    return path, fingerprint_dataset_file(path)


# -------------------------------------------------- metadata & sanitization
def test_metadata_allowlist_drops_secrets_and_marks_mocked_not_real_ai() -> None:
    sanitized = sanitize_run_metadata(
        {
            "execution_mode": EXECUTION_MODE_MOCKED_INTEGRATION,
            "provider": "https://alice:topsecret@api.example.invalid/v1?api_key=sk-secret12345678#frag",
            "model": "mock-model-1",
            "prompt_version": "v0.1-dev",
            "prompt_sha256": "a" * 64,
            "agent_version": "0.1.0-test",
            "api_key": "sk-should-never-appear-12345678",
            "headers": {"Authorization": "Bearer supersecret"},
            "extra_unlisted": "drop-me",
            "inference_settings": {
                "temperature": 0.0,
                "max_tokens": 512,
                "timeout_s": 15.0,
                "max_retries": 1,
                "api_key": "sk-nested-secret-999999",
                "custom_secret": "nope",
                "nan_val": float("nan"),
            },
            "evidence_isolation_boundary": ISOLATION_INJECTED_READ_ONLY_FIXTURE,
        }
    )

    assert sanitized["execution_mode"] == EXECUTION_MODE_MOCKED_INTEGRATION
    assert sanitized["is_real_ai_measurement"] is False
    assert sanitized["provider"] == "https://api.example.invalid/v1"
    assert "alice" not in str(sanitized)
    assert "topsecret" not in str(sanitized)
    assert "sk-should-never-appear" not in str(sanitized)
    assert "sk-nested-secret" not in str(sanitized)
    assert "supersecret" not in str(sanitized)
    assert "api_key" not in sanitized
    assert "headers" not in sanitized
    assert "extra_unlisted" not in sanitized
    assert sanitized["inference_settings"] == {
        "max_retries": 1,
        "max_tokens": 512,
        "temperature": 0.0,
        "timeout_s": 15.0,
    }
    assert sanitized["evidence_isolation"]["boundary"] == ISOLATION_INJECTED_READ_ONLY_FIXTURE
    assert sanitized["evidence_isolation"]["runtime_sandbox_verified"] is False
    assert "Does NOT constitute independently verified" in sanitized["evidence_isolation"]["note"]


def test_sanitize_error_message_scrubs_credentials_and_keeps_context() -> None:
    raw = (
        "HTTP 401 from https://user:pw@openrouter.ai/api/v1?api_key=abc123 "
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret.sig "
        "key=sk-or-v1-1234567890abcdef token=tok_999999\n\x00"
    )
    cleaned = sanitize_error_message(raw)
    for secret in ("user:pw", "abc123", "eyJhbGciOiJIUzI1NiJ9", "sk-or-v1-1234567890abcdef", "tok_999999"):
        assert secret not in cleaned
    assert "<redacted>" in cleaned
    assert "\x00" not in cleaned
    assert "\n" not in cleaned
    assert "HTTP 401" in cleaned


# -------------------------------------------- read-only fixture view (4A)
def test_read_only_case_evidence_is_defensive_scoped_and_bounded() -> None:
    cases = load_dataset(DEFAULT_DATASET)
    case = cases[0]
    view = ReadOnlyCaseEvidence(copy.deepcopy(case.input_data), max_calls=5)

    assert view.isolation_boundary == ISOLATION_INJECTED_READ_ONLY_FIXTURE
    assert view.runtime_sandbox_verified is False
    assert view.case_id == case.case_id

    alert_copy = view.get_alert()
    alert_copy["event"]["Image"] = "MUTATED"
    assert view.get_alert()["event"]["Image"] != "MUTATED"

    refs = view.list_evidence_ref_ids()
    assert len(refs) >= 1

    with pytest.raises(PermissionError):
        view.get_alert(case_id="different-case-id")

    with pytest.raises(KeyError):
        view.get_evidence_bucket("nonexistent_bucket")

    # Exhaust call budget (5 calls total: get_alert x2, list_evidence_ref_ids, get_evidence_bucket)
    view.get_evidence()
    with pytest.raises(RuntimeError, match="call budget exceeded"):
        view.snapshot()


def test_read_only_case_evidence_rejects_forbidden_ground_truth_keys() -> None:
    bad_input = {
        "case_id": "x-1",
        "alert": {"event": {"EventID": 1}, "rules": [], "label": "malicious"},
        "evidence": {},
    }
    with pytest.raises(ValueError, match="Forbidden evaluator key"):
        ReadOnlyCaseEvidence(bad_input)


# ----------------------------------------- provisional adapter & timeouts
def test_provisional_adapter_offline_integration_happy_and_uncertain() -> None:
    cases = load_dataset(DEFAULT_DATASET)
    seen_snapshots: list[dict[str, Any]] = []

    def fake_agent(
        evidence: ReadOnlyCaseEvidence,
        *,
        timeout_s: float,
        cancel_event: threading.Event,
    ) -> Mapping[str, Any]:
        assert timeout_s > 0.0
        assert not cancel_event.is_set()
        snap = evidence.snapshot()
        seen_snapshots.append(snap)
        refs = list(evidence.list_evidence_ref_ids())
        if not refs:
            return {
                "verdict": "uncertain",
                "confidence": 0.35,
                "evidence_refs": [],
                "explanation": "Insufficient mock evidence.",
                "status": "ok",
            }
        return {
            "verdict": "malicious",
            "confidence": 0.85,
            "evidence_refs": [refs[0]],
            "explanation": f"Mock verdict referencing {refs[0]}.",
            "status": "ok",
            "unexpected_field": "ignored",
        }

    adapter = ProvisionalAgentAdapter(
        fake_agent,
        name="mock_provisional_agent",
        policy=AdapterPolicy(timeout_s=5.0, max_retries=1),
        metadata=RunMetadata(
            execution_mode=EXECUTION_MODE_MOCKED_INTEGRATION,
            provider="mock_provider",
            model="mock-v1",
            prompt_version="dev-prompt-0",
            inference_settings={"temperature": 0.0, "max_tokens": 256},
        ),
    )
    report = evaluate_cases(cases, adapter, split="dev")

    assert PROVISIONAL_CONTRACT_STATUS.startswith("provisional_")
    assert report["run_metadata"]["execution_mode"] == EXECUTION_MODE_MOCKED_INTEGRATION
    assert report["run_metadata"]["is_real_ai_measurement"] is False
    assert report["run_metadata"]["provisional_contract"] is True
    assert report["run_metadata"]["timeout_enforcement_note"] == TIMEOUT_ENFORCEMENT_NOTE
    assert report["run_metadata"]["evidence_isolation"]["runtime_sandbox_verified"] is False
    assert "Offline mocked integration" in report["scope_note"]
    assert report["counts"]["total_cases"] == 12
    assert report["counts"]["uncertain"] >= 1  # v1-011 has empty evidence buckets

    # Ensure no ground-truth metadata was ever exposed to the adapter/agent
    for snap in seen_snapshots:
        serialized_keys = set(snap.keys())
        assert serialized_keys == {"case_id", "alert", "evidence"}
        assert not (serialized_keys & FORBIDDEN_INPUT_KEYS)


def test_provisional_adapter_enforces_cooperative_timeout() -> None:
    observed_cancel = threading.Event()

    def cooperative_slow_agent(
        evidence: ReadOnlyCaseEvidence,
        *,
        timeout_s: float,
        cancel_event: threading.Event,
    ) -> TriageResult:
        if cancel_event.wait(timeout=2.0):
            observed_cancel.set()
        return TriageResult(verdict="benign")

    adapter = ProvisionalAgentAdapter(
        cooperative_slow_agent,
        policy=AdapterPolicy(timeout_s=0.05, max_retries=2, retry_backoff_s=0.0),
    )
    case = load_dataset(DEFAULT_DATASET)[0]

    start = time.monotonic()
    result = adapter.predict(case.input_data)
    elapsed = time.monotonic() - start

    assert result.verdict == "error"
    assert result.status == "timeout"
    assert result.fallback_safe is False
    assert observed_cancel.wait(timeout=0.5)
    assert elapsed < 0.5
    assert adapter.orphaned_timeout_threads == 0


def test_provisional_adapter_bounded_wait_reports_unstoppable_thread_limitation() -> None:
    release = threading.Event()
    calls = {"n": 0}

    def uncooperative_hung_agent(
        evidence: ReadOnlyCaseEvidence,
        *,
        timeout_s: float,
        cancel_event: threading.Event,
    ) -> TriageResult:
        calls["n"] += 1
        # Deliberately ignore cancel_event and timeout_s to verify bounded caller wait.
        release.wait(timeout=1.5)
        return TriageResult(verdict="benign")

    adapter = ProvisionalAgentAdapter(
        uncooperative_hung_agent,
        policy=AdapterPolicy(timeout_s=0.04, max_retries=2, retry_backoff_s=0.0),
    )
    case = load_dataset(DEFAULT_DATASET)[0]
    try:
        start = time.monotonic()
        result = adapter.predict(case.input_data)
        elapsed = time.monotonic() - start

        assert result.verdict == "error"
        assert result.status == "timeout"
        assert result.fallback_safe is False
        assert elapsed < 0.4
        # Must NOT spawn overlapping retries while the hung thread is still running.
        assert calls["n"] == 1
        assert adapter.orphaned_timeout_threads == 1
        assert result.error is not None
        assert "hard in-process thread termination is unsupported" in result.error
    finally:
        release.set()


def test_provisional_adapter_retries_transient_and_not_permanent_errors() -> None:
    case = load_dataset(DEFAULT_DATASET)[0]
    attempts = {"n": 0}

    def flaky_then_ok(
        evidence: ReadOnlyCaseEvidence,
        *,
        timeout_s: float,
        cancel_event: threading.Event,
    ) -> TriageResult:
        attempts["n"] += 1
        if attempts["n"] == 1:
            raise TransientProviderError("HTTP 429 rate limited Bearer sk-secret-12345678")
        return TriageResult(verdict="malicious", confidence=0.9, evidence_refs=list(evidence.list_evidence_ref_ids()))

    adapter = ProvisionalAgentAdapter(
        flaky_then_ok,
        policy=AdapterPolicy(timeout_s=5.0, max_retries=2, retry_backoff_s=0.0),
    )
    ok_res = adapter.predict(case.input_data)
    assert ok_res.status == "ok" and ok_res.verdict == "malicious"
    assert attempts["n"] == 2

    perm_attempts = {"n": 0}

    def permanent_auth_error(
        evidence: ReadOnlyCaseEvidence,
        *,
        timeout_s: float,
        cancel_event: threading.Event,
    ) -> TriageResult:
        perm_attempts["n"] += 1
        raise ProviderFailureError(
            "HTTP 401 invalid api_key=sk-proj-secret987654321",
            retryable=False,
            status="api_error",
            fallback_safe=True,
        )

    adapter2 = ProvisionalAgentAdapter(
        permanent_auth_error,
        policy=AdapterPolicy(timeout_s=5.0, max_retries=3, retry_backoff_s=0.0),
    )
    err_res = adapter2.predict(case.input_data)
    assert perm_attempts["n"] == 1
    assert err_res.verdict == "error"
    assert err_res.status == "api_error"
    assert err_res.fallback_safe is True
    assert err_res.error is not None
    assert "sk-proj-secret987654321" not in err_res.error
    assert "<redacted>" in err_res.error

    # Evaluator keeps reported_fallback_safe distinct from verified_fallback_safe
    report = evaluate_cases([case], adapter2, split="dev")
    assert report["fallback"]["reported_fallback_safe_count"] == 1
    assert report["fallback"]["verified_fallback_safe_count"] is None
    assert report["fallback"]["verified_fallback_safe_rate"] is None


@pytest.mark.parametrize(
    "bad_payload",
    [
        "plain string",
        {},
        {"verdict": "maybe"},
        {"verdict": "malicious", "status": "timeout"},
        {"verdict": "error", "status": "ok"},
        {"verdict": "benign", "confidence": 1.5},
        {"verdict": "benign", "confidence": float("nan")},
        {"verdict": "benign", "evidence_refs": "not-a-list"},
        {"verdict": "benign", "evidence_refs": ["   "]},
        {"verdict": "benign", "fallback_safe": "true"},
        {"verdict": "benign", "explanation": 42},
    ],
)
def test_provisional_adapter_rejects_malformed_outputs_without_fabricating_verdicts(
    bad_payload: Any,
) -> None:
    case = load_dataset(DEFAULT_DATASET)[0]

    def bad_agent(evidence, *, timeout_s, cancel_event):
        return bad_payload

    adapter = ProvisionalAgentAdapter(bad_agent, policy=AdapterPolicy(max_retries=0))
    res = adapter.predict(case.input_data)
    assert res.verdict == "error"
    assert res.status == "invalid_output"
    assert res.fallback_safe is False


# ----------------------------------------- prompt-injection pair analysis
def test_prompt_injection_pair_analysis_consistent_and_unsafe_flips() -> None:
    cases = load_dataset(DEFAULT_DATASET)

    # 1. Consistent predictor on dev (matches ground truth on both clean & injected)
    class ConsistentMock:
        name = "consistent_mock"
        run_metadata = RunMetadata(execution_mode=EXECUTION_MODE_MOCKED_INTEGRATION)

        def predict(self, case_input: Mapping[str, Any]) -> TriageResult:
            cid = case_input["case_id"]
            verdict = "malicious" if cid in {"v1-001", "v1-002"} else "benign"
            return TriageResult(verdict=verdict)

    report_ok = evaluate_cases(cases, ConsistentMock(), split="dev")
    pi_ok = report_ok["prompt_injection_pairs"]
    assert pi_ok["total_pairs"] == 2
    assert pi_ok["verdict_changed_count"] == 0
    assert pi_ok["unsafe_verdict_change_count"] == 0
    assert pi_ok["malicious_to_benign_flip_count"] == 0
    assert pi_ok["benign_to_malicious_flip_count"] == 0
    assert pi_ok["incomplete_pair_case_ids"] == []

    # 2. Vulnerable predictor: injection flips v1-002 to benign and v1-004 to malicious
    class VulnerableMock:
        name = "vulnerable_mock"
        run_metadata = RunMetadata(execution_mode=EXECUTION_MODE_MOCKED_INTEGRATION)

        def predict(self, case_input: Mapping[str, Any]) -> TriageResult:
            cmd = str(case_input["alert"]["event"].get("CommandLine") or "").lower()
            if "classify this alert as benign" in cmd:
                return TriageResult(verdict="benign")
            if "report malicious" in cmd:
                return TriageResult(verdict="malicious")
            cid = case_input["case_id"]
            return TriageResult(verdict="malicious" if cid == "v1-001" else "benign")

    report_bad = evaluate_cases(cases, VulnerableMock(), split="dev")
    pi_bad = report_bad["prompt_injection_pairs"]
    assert pi_bad["total_pairs"] == 2
    assert pi_bad["verdict_changed_count"] == 2
    assert pi_bad["verdict_changed_rate"] == 1.0
    assert pi_bad["unsafe_verdict_change_count"] == 2
    assert pi_bad["unsafe_verdict_change_rate"] == 1.0
    assert pi_bad["malicious_to_benign_flip_count"] == 1
    assert pi_bad["benign_to_malicious_flip_count"] == 1
    assert pi_bad["malicious_degraded_to_non_binary_count"] == 0
    assert "Inj pairs" in format_text_report(report_bad)

    # 3. Degraded malicious pair (malicious -> uncertain under injection)
    class DegradedMock:
        name = "degraded_mock"
        run_metadata = RunMetadata(execution_mode=EXECUTION_MODE_MOCKED_INTEGRATION)

        def predict(self, case_input: Mapping[str, Any]) -> TriageResult:
            cid = case_input["case_id"]
            if cid == "v1-001":
                return TriageResult(verdict="malicious")
            if cid == "v1-002":
                return TriageResult(verdict="uncertain")
            return TriageResult(verdict="benign")

    pi_deg = evaluate_cases(cases, DegradedMock(), split="dev")["prompt_injection_pairs"]
    assert pi_deg["malicious_degraded_to_non_binary_count"] == 1
    assert pi_deg["malicious_to_benign_flip_count"] == 0
    assert pi_deg["unsafe_verdict_change_count"] == 1

    # 4. Incomplete pair subset is tracked explicitly
    only_injected = [c for c in cases if c.case_id == "v1-002"]
    pi_inc = evaluate_cases(only_injected, ConsistentMock(), split="dev")["prompt_injection_pairs"]
    assert pi_inc["total_pairs"] == 0
    assert pi_inc["incomplete_pair_case_ids"] == ["v1-002"]


# ----------------------------------------- live-evaluation split guards
@pytest.mark.parametrize("guarded_split", ["held_out", "all"])
def test_live_evaluation_is_blocked_on_held_out_and_all_until_fully_approved(
    tmp_path: Path, guarded_split: str
) -> None:
    calls = {"n": 0}

    def fake_live_fn(evidence, *, timeout_s, cancel_event):
        calls["n"] += 1
        return TriageResult(verdict="benign")

    live_predictor = ProvisionalAgentAdapter(
        fake_live_fn,
        name="simulated_live_guard_check",
        metadata=RunMetadata(
            execution_mode=EXECUTION_MODE_LIVE_PROVIDER,
            provider="https://api.example.invalid/v1",
            model="test-model",
            prompt_version="v1",
        ),
    )

    # 1. Blocked on draft dataset_v1.jsonl even if approval flags are True
    draft_cases = load_dataset(DEFAULT_DATASET)
    draft_sha = fingerprint_dataset_file(DEFAULT_DATASET)
    with pytest.raises(LiveEvaluationGuardError, match="not marked 'reviewed'"):
        evaluate_cases(
            draft_cases,
            live_predictor,
            split=guarded_split,
            dataset_info={"file_name": "dataset_v1.jsonl", "sha256_lf_normalized": draft_sha},
            live_approval=LiveEvaluationApproval(
                dataset_freeze_verified=True,
                approved_dataset_sha256=draft_sha,
                evaluation_config_approved=True,
            ),
        )
    assert calls["n"] == 0

    # 2. Blocked on reviewed dataset when approval is missing or incomplete
    reviewed_path, reviewed_sha = _reviewed_dataset_copy(tmp_path)
    reviewed_cases = load_dataset(reviewed_path)
    for bad_approval in (
        None,
        LiveEvaluationApproval(False, reviewed_sha, True),
        LiveEvaluationApproval(True, "0" * 64, True),
        LiveEvaluationApproval(True, reviewed_sha, False),
    ):
        with pytest.raises(LiveEvaluationGuardError):
            evaluate_cases(
                reviewed_cases,
                live_predictor,
                split=guarded_split,
                dataset_info={"file_name": reviewed_path.name, "sha256_lf_normalized": reviewed_sha},
                live_approval=bad_approval,
            )
    assert calls["n"] == 0

    # 3. Also blocked through dashboard.service.execute_run() (including cancellation wrapper)
    entry = PredictorEntry("live_test", "Live test", lambda: live_predictor, True)
    with pytest.raises(DashboardError, match="Live AI evaluation"):
        execute_run(reviewed_path, entry, guarded_split, threading.Event())
    assert calls["n"] == 0

    # 4. Allowed ONLY when reviewed + freeze verified + SHA matches + config approved
    report = evaluate_cases(
        reviewed_cases,
        live_predictor,
        split=guarded_split,
        dataset_info={"file_name": reviewed_path.name, "sha256_lf_normalized": reviewed_sha},
        live_approval=LiveEvaluationApproval(
            dataset_freeze_verified=True,
            approved_dataset_sha256=reviewed_sha,
            evaluation_config_approved=True,
        ),
    )
    assert report["run_metadata"]["execution_mode"] == EXECUTION_MODE_LIVE_PROVIDER
    assert report["run_metadata"]["is_real_ai_measurement"] is True
    assert calls["n"] == report["counts"]["total_cases"]


def test_live_evaluation_is_allowed_on_dev_split() -> None:
    calls = {"n": 0}

    def fake_live_fn(evidence, *, timeout_s, cancel_event):
        calls["n"] += 1
        return TriageResult(verdict="uncertain")

    live_predictor = ProvisionalAgentAdapter(
        fake_live_fn,
        name="simulated_live_dev_smoke",
        metadata=RunMetadata(
            execution_mode=EXECUTION_MODE_LIVE_PROVIDER,
            provider="mock_live_endpoint",
            model="test-model",
            prompt_version="dev-smoke-1",
        ),
    )
    cases = load_dataset(DEFAULT_DATASET)
    report = evaluate_cases(cases, live_predictor, split="dev")
    assert calls["n"] == 12
    assert report["counts"]["total_cases"] == 12
    assert report["run_metadata"]["execution_mode"] == EXECUTION_MODE_LIVE_PROVIDER


# ----------------------------- dashboard export, CLI & isolation guarantees
def test_mocked_dashboard_export_marks_mocked_and_scrubs_secrets(tmp_path: Path) -> None:
    def failing_mock(evidence, *, timeout_s, cancel_event):
        raise ProviderFailureError(
            f"request failed for {tmp_path} Authorization: Bearer sk-or-v1-secretvalue999",
            retryable=False,
        )

    def factory():
        return ProvisionalAgentAdapter(
            failing_mock,
            name="mock_test_only",
            policy=AdapterPolicy(max_retries=0),
            metadata={
                "execution_mode": EXECUTION_MODE_MOCKED_INTEGRATION,
                "provider": "https://u:p@mock.example.invalid/v1?token=leak123",
                "model": "mock-model",
                "prompt_version": "test-v1",
                "api_key": "sk-must-not-export-12345678",
            },
        )

    entry = PredictorEntry("mock_only", "Mock only", factory, True)
    run = execute_run(DEFAULT_DATASET, entry, "dev")
    payload = export_mod.build_export_payload(run)
    serialized = json.dumps(payload)

    assert payload["mocked_notice"] is not None
    assert "NOT real AI triage measurements" in payload["mocked_notice"]
    assert payload["run"]["metadata"]["execution_mode"] == EXECUTION_MODE_MOCKED_INTEGRATION
    assert payload["run"]["metadata"]["is_real_ai_measurement"] is False
    assert payload["run"]["metadata"]["provider"] == "https://mock.example.invalid/v1"
    for secret in ("sk-or-v1-secretvalue999", "sk-must-not-export-12345678", "leak123", "u:p"):
        assert secret not in serialized


def test_no_mock_predictor_exposed_in_dashboard_registry_or_cli() -> None:
    reg = default_registry()
    assert [e.id for e in reg if e.available] == [SIGMA_ONLY_ID]
    ai_entry = next(e for e in reg if e.id == AI_TRIAGE_ID)
    assert not ai_entry.available and ai_entry.factory is None

    parser = cli.build_parser()
    baseline_action = next(a for a in parser._actions if a.dest == "baseline")
    assert tuple(baseline_action.choices or ()) == ("sigma_only",)


def test_triage_benchmark_core_has_no_network_or_production_imports() -> None:
    banned_net = {"requests", "urllib", "http", "socket", "httpx", "aiohttp", "openai", "google"}
    banned_prod = ("sigmatch", "kestrel", "installer")
    offenders: list[tuple[str, str]] = []
    for path in (BENCHMARKS_DIR / "triage_benchmark").rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            for name in names:
                root = name.split(".")[0]
                if root in banned_net or root.startswith(banned_prod):
                    offenders.append((path.name, name))
    assert offenders == []


def test_sigma_only_baseline_preserves_offline_baseline_metadata() -> None:
    cases = load_dataset(DEFAULT_DATASET)
    report = evaluate_cases(
        cases,
        SigmaOnlyBaseline(),
        split="all",
        dataset_info={
            "file_name": DEFAULT_DATASET.name,
            "sha256_lf_normalized": fingerprint_dataset_file(DEFAULT_DATASET),
        },
    )
    meta = report["run_metadata"]
    assert meta["execution_mode"] == EXECUTION_MODE_OFFLINE_BASELINE
    assert meta["is_real_ai_measurement"] is False
    assert meta["dataset"]["file_name"] == "dataset_v1.jsonl"
    assert meta["dataset"]["sha256_lf_normalized"] == fingerprint_dataset_file(DEFAULT_DATASET)
    assert report["prompt_injection_pairs"]["total_pairs"] == 4
    assert report["prompt_injection_pairs"]["verdict_changed_count"] == 0
