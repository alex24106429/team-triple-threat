"""Unit tests for the offline triage benchmark evaluator and baseline."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping

import pytest

from benchmarks.triage_benchmark import (
    SigmaOnlyBaseline,
    TriageResult,
    evaluate_cases,
    format_text_report,
    load_dataset,
)
from benchmarks.triage_benchmark.cli import main as cli_main
from benchmarks.triage_benchmark.schema import validate_case

PILOT_DATASET = Path("benchmarks/dataset_pilot.jsonl")


class _MappingPredictor:
    def __init__(self, responses: dict[str, Any], name: str = "mock_predictor") -> None:
        self._responses = responses
        self.name = name
        self.seen_inputs: list[Mapping[str, Any]] = []

    def predict(self, case_input: Mapping[str, Any]) -> TriageResult:
        self.seen_inputs.append(case_input)
        case_id = str(case_input["case_id"])
        item = self._responses[case_id]
        if isinstance(item, Exception):
            raise item
        return item


def _make_case(case_id: str, label: str, split: str = "held_out", ref_id: str = "r-1"):
    return validate_case(
        {
            "input": {
                "case_id": case_id,
                "alert": {
                    "event": {"EventID": 1},
                    "rules": [{"id": f"rule-{case_id}", "title": "Synthetic"}],
                },
                "evidence": {
                    "process_tree": [{"ref_id": ref_id, "pid": 1}],
                },
            },
            "ground_truth": {
                "label": label,
                "split": split,
                "variant_group": f"vg-{case_id}",
                "category": "other",
                "expected_evidence_refs": [ref_id],
                "notes": "Synthetic unit test case.",
            },
        }
    )


def test_sigma_only_baseline_on_pilot_dataset() -> None:
    cases = load_dataset(PILOT_DATASET)
    report = evaluate_cases(cases, SigmaOnlyBaseline(), split="all")

    assert report["counts"]["total_cases"] == 7
    assert report["counts"]["binary_verdicts"] == 7
    assert report["counts"]["uncertain"] == 0
    assert report["counts"]["error"] == 0
    assert report["confusion_matrix"]["tp"] == 4
    assert report["confusion_matrix"]["fp"] == 3
    assert report["confusion_matrix"]["tn"] == 0
    assert report["confusion_matrix"]["fn"] == 0
    assert report["metrics"]["accuracy"] == round(4 / 7, 4)
    assert report["metrics"]["coverage"] == 1.0
    assert report["metrics"]["precision"] == round(4 / 7, 4)
    assert report["metrics"]["recall"] == 1.0
    assert report["metrics"]["false_negative_rate"] == 0.0
    assert report["metrics"]["false_positive_rate"] == 1.0
    assert report["latency_ms"]["median"] >= 0.0
    assert report["latency_ms"]["max"] >= report["latency_ms"]["median"]


def test_uncertain_and_error_do_not_inflate_accuracy_or_recall() -> None:
    cases = [
        _make_case("m1", "malicious"),
        _make_case("m2", "malicious"),
        _make_case("b1", "benign"),
        _make_case("b2", "benign"),
    ]
    predictor = _MappingPredictor(
        {
            "m1": TriageResult(verdict="malicious", confidence=0.9, evidence_refs=["r-1"]),
            "m2": TriageResult(verdict="uncertain", confidence=0.4, evidence_refs=["r-1"]),
            "b1": TriageResult(verdict="benign", confidence=0.8, evidence_refs=["r-1"]),
            "b2": RuntimeError("simulated timeout"),
        }
    )
    report = evaluate_cases(cases, predictor)

    # Ensure ground truth was never exposed to predictor
    for seen in predictor.seen_inputs:
        assert "ground_truth" not in seen
        assert "label" not in seen

    cm = report["confusion_matrix"]
    assert cm["tp"] == 1
    assert cm["tn"] == 1
    assert cm["fp"] == 0
    assert cm["fn"] == 0
    assert cm["uncertain_on_malicious"] == 1
    assert cm["error_on_benign"] == 1

    # Accuracy denominator is ALL 4 cases: (1 + 1) / 4 = 0.5
    assert report["metrics"]["accuracy"] == 0.5
    # Coverage is binary_verdicts / total = 2 / 4 = 0.5
    assert report["metrics"]["coverage"] == 0.5
    # Recall denominator is ALL 2 malicious cases: 1 / 2 = 0.5
    assert report["metrics"]["recall"] == 0.5
    assert report["metrics"]["false_negative_rate"] == 0.5
    # FPR denominator is ALL 2 benign cases: 0 / 2 = 0.0
    assert report["metrics"]["false_positive_rate"] == 0.0
    # Precision on predicted positives: 1 / 1 = 1.0
    assert report["metrics"]["precision"] == 1.0

    # Failure fallback tracking: raised exception is NEVER assumed safe
    assert report["fallback"]["failure_cases"] == 1
    assert report["fallback"]["reported_fallback_safe_count"] == 0
    assert report["fallback"]["reported_fallback_safe_rate"] == 0.0
    assert report["fallback"]["verified_fallback_safe_count"] is None
    assert report["fallback"]["verified_fallback_safe_rate"] is None
    b2_row = next(r for r in report["cases"] if r["case_id"] == "b2")
    assert b2_row["status"] == "api_error"
    assert b2_row["reported_fallback_safe"] is None
    assert b2_row["verified_fallback_safe"] is None


def test_evidence_ref_validation_deduplicates_and_keeps_explanation() -> None:
    cases = [_make_case("c1", "malicious", ref_id="ev-real")]
    predictor = _MappingPredictor(
        {
            "c1": TriageResult(
                verdict="malicious",
                confidence=0.75,
                evidence_refs=["ev-real", "ev-real", "ev-hallucinated", "ev-hallucinated"],
                explanation="Observed synthetic suspicious behavior in ev-real.",
            )
        }
    )
    report = evaluate_cases(cases, predictor)
    ev = report["evidence_ref_validation"]
    assert ev["unique_refs_reported"] == 2
    assert ev["unique_refs_invalid"] == 1
    assert ev["duplicate_refs_ignored"] == 2
    assert ev["cases_with_invalid_ref"] == 1
    assert ev["invalid_ref_case_rate"] == 1.0
    assert "NOT evaluated automatically" in ev["note"]
    assert report["cases"][0]["explanation"] == "Observed synthetic suspicious behavior in ev-real."
    assert report["cases"][0]["evidence_refs"] == ["ev-real", "ev-hallucinated"]
    assert report["cases"][0]["duplicate_evidence_ref_count"] == 2
    assert ev["cases_with_refs"] == 1
    assert ev["cases_without_refs"] == 0
    assert ev["cases_with_only_valid_refs"] == 0
    assert ev["invalid_ref_case_rate_among_cases_with_refs"] == 1.0
    assert ev["invalid_ref_rate_among_reported_refs"] == 0.5


def test_invalid_predictor_output_is_captured_safely() -> None:
    cases = [_make_case("c1", "benign")]
    predictor = _MappingPredictor({"c1": {"not": "a TriageResult"}})
    report = evaluate_cases(cases, predictor)
    assert report["counts"]["error"] == 1
    assert report["cases"][0]["status"] == "invalid_output"
    assert report["metrics"]["accuracy"] == 0.0
    assert report["metrics"]["coverage"] == 0.0
    assert report["fallback"]["failure_cases"] == 1
    assert report["fallback"]["reported_fallback_safe_count"] == 0
    assert report["fallback"]["reported_fallback_safe_rate"] == 0.0
    assert report["fallback"]["verified_fallback_safe_rate"] is None


@pytest.mark.parametrize(
    "bad_result",
    [
        TriageResult(verdict="malicious", fallback_safe="yes"),  # type: ignore[arg-type]
        TriageResult(verdict="malicious", explanation=123),  # type: ignore[arg-type]
        TriageResult(verdict="malicious", evidence_refs="ev-1"),  # type: ignore[arg-type]
        TriageResult(verdict="malicious", evidence_refs=["   "]),
        TriageResult(verdict="malicious", confidence=float("nan")),
        TriageResult(verdict="malicious", confidence=True),  # type: ignore[arg-type]
        TriageResult(verdict="malicious", status="timeout", fallback_safe=True),
        TriageResult(verdict="error", status="ok", fallback_safe=True),
        TriageResult(verdict="malicious", error=404),  # type: ignore[arg-type]
    ],
)
def test_malformed_triage_result_fields_are_invalid_output(bad_result: TriageResult) -> None:
    cases = [_make_case("c1", "malicious")]
    report = evaluate_cases(cases, _MappingPredictor({"c1": bad_result}))
    assert report["counts"]["error"] == 1
    row = report["cases"][0]
    assert row["status"] == "invalid_output"
    assert row["predicted_verdict"] == "error"
    assert row["reported_fallback_safe"] is None
    assert row["verified_fallback_safe"] is None
    assert report["fallback"]["reported_fallback_safe_count"] == 0


def test_explicit_reported_fallback_safe_on_timeout_is_distinct_from_verified() -> None:
    cases = [_make_case("c1", "malicious")]
    predictor = _MappingPredictor(
        {
            "c1": TriageResult(
                verdict="error",
                status="timeout",
                fallback_safe=True,
                error="simulated timeout after 15s",
            )
        }
    )
    report = evaluate_cases(cases, predictor)
    assert report["fallback"]["failure_cases"] == 1
    assert report["fallback"]["reported_fallback_safe_count"] == 1
    assert report["fallback"]["reported_fallback_safe_rate"] == 1.0
    assert report["fallback"]["verified_fallback_safe_count"] is None
    assert report["fallback"]["verified_fallback_safe_rate"] is None
    row = report["cases"][0]
    assert row["status"] == "timeout"
    assert row["reported_fallback_safe"] is True
    assert row["verified_fallback_safe"] is None


def test_split_filter_and_text_format() -> None:
    cases = load_dataset(PILOT_DATASET)
    report = evaluate_cases(cases, SigmaOnlyBaseline(), split="held_out")
    assert report["counts"]["total_cases"] == 4
    text = format_text_report(report)
    assert "sigma_only_baseline" in text
    assert "NOT semantic grounding" in text
    assert "coverage" in text


def test_cli_outputs_json_from_repo_root(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out_file = tmp_path / "report.json"
    exit_code = cli_main(
        [
            "--dataset",
            str(PILOT_DATASET),
            "--split",
            "dev",
            "--format",
            "json",
            "--output",
            str(out_file),
        ]
    )
    assert exit_code == 0
    captured = json.loads(capsys.readouterr().out)
    assert captured["counts"]["total_cases"] == 3
    assert out_file.is_file()
