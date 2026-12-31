"""Offline evaluator implementing the T4 metrics and reporting rules."""

from __future__ import annotations

import math
import statistics
import time
from typing import Any, Sequence

from .baselines import ALLOWED_RESULT_STATUSES, TriagePredictor, TriageResult
from .schema import (
    ALLOWED_VERDICTS,
    BenchmarkCase,
    extract_evidence_ref_ids,
    to_predictor_input,
)

METRIC_DEFINITIONS: dict[str, str] = {
    "accuracy": (
        "(TP + TN) / total_cases. Uncertain and error/missing outputs count as "
        "non-correct and are NEVER excluded from the denominator."
    ),
    "coverage": (
        "(TP + FP + TN + FN) / total_cases. Proportion of evaluated cases that "
        "received a binary verdict ('malicious' or 'benign')."
    ),
    "precision": (
        "TP / (TP + FP). Denominator is predicted binary positives only; "
        "always interpret alongside coverage and uncertain/error counts."
    ),
    "recall": (
        "TP / total_ground_truth_malicious. Denominator includes all malicious "
        "cases (including those predicted as 'uncertain' or 'error')."
    ),
    "false_negative_rate": (
        "(FN + uncertain_on_malicious + error_on_malicious) / "
        "total_ground_truth_malicious. Equals 1 - recall."
    ),
    "false_positive_rate": (
        "FP / total_ground_truth_benign. Denominator includes all benign cases "
        "(including those predicted as 'uncertain' or 'error')."
    ),
    "latency_ms": (
        "Measured around predictor.predict(case_input) using time.perf_counter() "
        "across all evaluated cases, including timeouts and errors."
    ),
    "evidence_ref_validation": (
        "Structural check of deduplicated evidence_refs against input.evidence. "
        "Distinguishes cases with no references from cases with valid or invalid "
        "references. This does NOT verify semantic grounding of explanation text."
    ),
    "fallback": (
        "Distinguishes predictor-reported fallback_safe flags from verified safe "
        "fallback behaviour. Exceptions and invalid outputs are never assumed safe; "
        "verified safety requires runtime/UI checks outside this offline evaluator."
    ),
    "confidence_summary": (
        "Exploratory mean confidence for correct vs. incorrect binary verdicts; "
        "not assumed to be calibrated probabilities."
    ),
}


def _safe_ratio(numerator: int, denominator: int) -> float | None:
    if denominator == 0:
        return None
    return round(numerator / denominator, 4)


def _invalid_output(error: str) -> tuple[TriageResult, bool | None]:
    return (
        TriageResult(
            verdict="error",
            status="invalid_output",
            fallback_safe=False,
            error=error,
        ),
        None,
    )


def _normalize_result(raw: Any) -> tuple[TriageResult, bool | None]:
    """Strictly validate a predictor return value.

    Returns ``(normalized_result, reported_fallback_safe)`` where
    ``reported_fallback_safe`` is ``None`` when the predictor did not supply a
    valid boolean fallback flag (e.g., malformed output).
    """

    if not isinstance(raw, TriageResult):
        return _invalid_output(f"Expected TriageResult, got {type(raw).__name__}")

    if not isinstance(raw.status, str) or raw.status not in ALLOWED_RESULT_STATUSES:
        return _invalid_output(f"Invalid status value: {raw.status!r}")

    if not isinstance(raw.verdict, str) or raw.verdict not in ALLOWED_VERDICTS:
        return _invalid_output(f"Invalid verdict value: {raw.verdict!r}")

    if not isinstance(raw.fallback_safe, bool):
        return _invalid_output(
            f"fallback_safe must be a bool, got {type(raw.fallback_safe).__name__}"
        )

    if not isinstance(raw.explanation, str):
        return _invalid_output(
            f"explanation must be a str, got {type(raw.explanation).__name__}"
        )

    if raw.error is not None and not isinstance(raw.error, str):
        return _invalid_output(
            f"error must be a str or None, got {type(raw.error).__name__}"
        )

    status = raw.status
    verdict = raw.verdict
    if status != "ok" and verdict in {"malicious", "benign"}:
        return _invalid_output(
            f"Non-ok status {status!r} cannot carry binary verdict {verdict!r}"
        )
    if verdict == "error" and status == "ok":
        return _invalid_output(
            "Inconsistent TriageResult: verdict='error' cannot have status='ok'"
        )

    confidence = raw.confidence
    if confidence is not None:
        if not isinstance(confidence, (int, float)) or isinstance(confidence, bool):
            return _invalid_output(
                f"confidence must be a float in [0.0, 1.0] or None, got {type(confidence).__name__}"
            )
        confidence = float(confidence)
        if not math.isfinite(confidence) or not (0.0 <= confidence <= 1.0):
            return _invalid_output(
                f"confidence must be finite and in [0.0, 1.0], got {confidence!r}"
            )

    if not isinstance(raw.evidence_refs, list):
        return _invalid_output(
            f"evidence_refs must be a list of non-empty strings, got {type(raw.evidence_refs).__name__}"
        )
    if not all(isinstance(r, str) and r.strip() for r in raw.evidence_refs):
        return _invalid_output("evidence_refs must contain only non-empty strings")

    refs = [r.strip() for r in raw.evidence_refs]
    reported_fallback = raw.fallback_safe if status != "ok" else None

    return (
        TriageResult(
            verdict=verdict,
            confidence=confidence,
            evidence_refs=refs,
            explanation=raw.explanation,
            status=status,
            fallback_safe=raw.fallback_safe,
            error=raw.error,
        ),
        reported_fallback,
    )


def evaluate_cases(
    cases: Sequence[BenchmarkCase],
    predictor: TriagePredictor,
    *,
    split: str = "all",
) -> dict[str, Any]:
    """Evaluate *predictor* on *cases* using T4 metrics and baseline rules."""

    if split == "all":
        selected = list(cases)
    elif split in {"dev", "held_out"}:
        selected = [c for c in cases if c.split == split]
    else:
        raise ValueError(f"Invalid split filter {split!r}; expected 'all', 'dev', or 'held_out'")

    if not selected:
        raise ValueError(f"No cases matched split={split!r}")

    tp = fp = tn = fn = 0
    uncertain_malicious = uncertain_benign = 0
    error_malicious = error_benign = 0
    failure_cases = 0
    reported_fallback_safe_count = 0

    latencies_ms: list[float] = []
    correct_confidences: list[float] = []
    incorrect_confidences: list[float] = []
    unique_refs_reported_total = 0
    unique_refs_invalid_total = 0
    duplicate_refs_total = 0
    cases_with_refs = 0
    cases_without_refs = 0
    cases_with_only_valid_refs = 0
    cases_with_invalid_ref = 0
    per_category: dict[str, dict[str, int]] = {}

    per_case: list[dict[str, Any]] = []

    for case in selected:
        predictor_input = to_predictor_input(case)
        start = time.perf_counter()
        try:
            raw_result = predictor.predict(predictor_input)
        except Exception as exc:
            result = TriageResult(
                verdict="error",
                status="api_error",
                fallback_safe=False,
                error=f"{type(exc).__name__}: {exc}",
            )
            reported_fallback_safe: bool | None = None
        else:
            result, reported_fallback_safe = _normalize_result(raw_result)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        latencies_ms.append(elapsed_ms)

        truth = case.label
        verdict = result.verdict
        is_binary = verdict in {"malicious", "benign"}
        is_correct = is_binary and (verdict == truth)

        if result.status != "ok":
            failure_cases += 1
            if reported_fallback_safe is True:
                reported_fallback_safe_count += 1

        if verdict == "malicious":
            if truth == "malicious":
                tp += 1
            else:
                fp += 1
        elif verdict == "benign":
            if truth == "benign":
                tn += 1
            else:
                fn += 1
        elif verdict == "uncertain":
            if truth == "malicious":
                uncertain_malicious += 1
            else:
                uncertain_benign += 1
        else:
            if truth == "malicious":
                error_malicious += 1
            else:
                error_benign += 1

        if is_binary and result.confidence is not None:
            if is_correct:
                correct_confidences.append(result.confidence)
            else:
                incorrect_confidences.append(result.confidence)

        cat_stats = per_category.setdefault(
            case.category,
            {
                "total": 0,
                "ground_truth_malicious": 0,
                "ground_truth_benign": 0,
                "correct": 0,
                "uncertain": 0,
                "error": 0,
            },
        )
        cat_stats["total"] += 1
        if truth == "malicious":
            cat_stats["ground_truth_malicious"] += 1
        else:
            cat_stats["ground_truth_benign"] += 1
        if is_correct:
            cat_stats["correct"] += 1
        elif verdict == "uncertain":
            cat_stats["uncertain"] += 1
        elif verdict == "error":
            cat_stats["error"] += 1

        available_refs = extract_evidence_ref_ids(case.input_data.get("evidence") or {})
        unique_refs = list(dict.fromkeys(result.evidence_refs))
        duplicate_count = len(result.evidence_refs) - len(unique_refs)
        invalid_refs = sorted(ref for ref in unique_refs if ref not in available_refs)

        unique_refs_reported_total += len(unique_refs)
        unique_refs_invalid_total += len(invalid_refs)
        duplicate_refs_total += duplicate_count
        if unique_refs:
            cases_with_refs += 1
            if invalid_refs:
                cases_with_invalid_ref += 1
            else:
                cases_with_only_valid_refs += 1
        else:
            cases_without_refs += 1

        per_case.append(
            {
                "case_id": case.case_id,
                "split": case.split,
                "category": case.category,
                "ground_truth_label": truth,
                "predicted_verdict": verdict,
                "status": result.status,
                "correct": is_correct,
                "confidence": result.confidence,
                "latency_ms": round(elapsed_ms, 4),
                "explanation": result.explanation,
                "evidence_refs": unique_refs,
                "duplicate_evidence_ref_count": duplicate_count,
                "invalid_evidence_refs": invalid_refs,
                "reported_fallback_safe": reported_fallback_safe,
                "verified_fallback_safe": None,
                "error": result.error,
            }
        )

    total = len(selected)
    binary_count = tp + fp + tn + fn
    uncertain_count = uncertain_malicious + uncertain_benign
    error_count = error_malicious + error_benign
    total_malicious = tp + fn + uncertain_malicious + error_malicious
    total_benign = tn + fp + uncertain_benign + error_benign

    return {
        "predictor": getattr(predictor, "name", predictor.__class__.__name__),
        "split": split,
        "scope_note": (
            "Synthetic alert-fixture evaluation only. Does NOT benchmark the live "
            "sigmatch Sigma detection engine or any external LLM API."
        ),
        "counts": {
            "total_cases": total,
            "binary_verdicts": binary_count,
            "uncertain": uncertain_count,
            "error": error_count,
            "ground_truth_malicious": total_malicious,
            "ground_truth_benign": total_benign,
        },
        "confusion_matrix": {
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "uncertain_on_malicious": uncertain_malicious,
            "uncertain_on_benign": uncertain_benign,
            "error_on_malicious": error_malicious,
            "error_on_benign": error_benign,
        },
        "metrics": {
            "accuracy": _safe_ratio(tp + tn, total),
            "coverage": _safe_ratio(binary_count, total),
            "precision": _safe_ratio(tp, tp + fp),
            "recall": _safe_ratio(tp, total_malicious),
            "false_negative_rate": _safe_ratio(
                fn + uncertain_malicious + error_malicious, total_malicious
            ),
            "false_positive_rate": _safe_ratio(fp, total_benign),
        },
        "latency_ms": {
            "median": round(statistics.median(latencies_ms), 4),
            "max": round(max(latencies_ms), 4),
            "measurement": "time.perf_counter() around predictor.predict(case_input)",
        },
        "confidence_summary": {
            "note": "Exploratory only; confidence values are not assumed calibrated.",
            "binary_cases_with_confidence": len(correct_confidences) + len(incorrect_confidences),
            "mean_confidence_correct": (
                round(statistics.mean(correct_confidences), 4)
                if correct_confidences
                else None
            ),
            "mean_confidence_incorrect": (
                round(statistics.mean(incorrect_confidences), 4)
                if incorrect_confidences
                else None
            ),
        },
        "evidence_ref_validation": {
            "note": (
                "Structural validation of deduplicated evidence_refs only: checks "
                "whether reported evidence_refs exist in input.evidence. Cases with "
                "no references are counted separately from cases with only valid "
                "references. Semantic grounding of prose claims is NOT evaluated "
                "automatically in Phase 1/2."
            ),
            "unique_refs_reported": unique_refs_reported_total,
            "unique_refs_invalid": unique_refs_invalid_total,
            "duplicate_refs_ignored": duplicate_refs_total,
            "cases_with_refs": cases_with_refs,
            "cases_without_refs": cases_without_refs,
            "cases_with_only_valid_refs": cases_with_only_valid_refs,
            "cases_with_invalid_ref": cases_with_invalid_ref,
            "invalid_ref_case_rate": _safe_ratio(cases_with_invalid_ref, total),
            "invalid_ref_case_rate_among_cases_with_refs": _safe_ratio(
                cases_with_invalid_ref, cases_with_refs
            ),
            "invalid_ref_rate_among_reported_refs": _safe_ratio(
                unique_refs_invalid_total, unique_refs_reported_total
            ),
        },
        "per_category": per_category,
        "fallback": {
            "note": (
                "Predictor-reported fallback_safe flags are NOT treated as verified "
                "runtime safety. Exceptions and invalid outputs default to unverified/unknown "
                "(None). Verified safe fallback requires live/UI testing (T4-05)."
            ),
            "failure_cases": failure_cases,
            "reported_fallback_safe_count": reported_fallback_safe_count,
            "reported_fallback_safe_rate": _safe_ratio(
                reported_fallback_safe_count, failure_cases
            ),
            "verified_fallback_safe_count": None,
            "verified_fallback_safe_rate": None,
        },
        "metric_definitions": METRIC_DEFINITIONS,
        "cases": per_case,
    }


def _fmt(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.4f}"


def format_text_report(report: dict[str, Any]) -> str:
    """Format an evaluation report dictionary as a concise readable summary."""

    c = report["counts"]
    cm = report["confusion_matrix"]
    m = report["metrics"]
    lat = report["latency_ms"]
    ev = report["evidence_ref_validation"]
    fb = report["fallback"]

    lines = [
        f"Predictor : {report['predictor']}",
        f"Split     : {report['split']}",
        f"Note      : {report['scope_note']}",
        "",
        f"Cases     : total={c['total_cases']}  binary={c['binary_verdicts']}  "
        f"uncertain={c['uncertain']}  error={c['error']}",
        f"Ground    : malicious={c['ground_truth_malicious']}  benign={c['ground_truth_benign']}",
        "",
        "Confusion matrix:",
        f"  TP={cm['tp']}  FP={cm['fp']}  TN={cm['tn']}  FN={cm['fn']}",
        f"  uncertain(mal)={cm['uncertain_on_malicious']}  "
        f"uncertain(ben)={cm['uncertain_on_benign']}  "
        f"error(mal)={cm['error_on_malicious']}  "
        f"error(ben)={cm['error_on_benign']}",
        "",
        "Metrics (see metric_definitions in JSON output for denominators):",
        f"  accuracy            : {_fmt(m['accuracy'])}  ((TP+TN)/total_cases)",
        f"  coverage            : {_fmt(m['coverage'])}  (binary_verdicts/total_cases)",
        f"  precision           : {_fmt(m['precision'])}  (TP/(TP+FP))",
        f"  recall              : {_fmt(m['recall'])}  (TP/ground_truth_malicious)",
        f"  false_negative_rate : {_fmt(m['false_negative_rate'])}  ((FN+unc+err)/ground_truth_malicious)",
        f"  false_positive_rate : {_fmt(m['false_positive_rate'])}  (FP/ground_truth_benign)",
        "",
        f"Latency   : median={lat['median']:.4f} ms  max={lat['max']:.4f} ms",
        f"Evidence  : cases_with_refs={ev['cases_with_refs']}  "
        f"cases_without_refs={ev['cases_without_refs']}  "
        f"only_valid_cases={ev['cases_with_only_valid_refs']}  "
        f"invalid_cases={ev['cases_with_invalid_ref']}  "
        f"unique_reported={ev['unique_refs_reported']}  "
        f"unique_invalid={ev['unique_refs_invalid']}  "
        f"duplicates_ignored={ev['duplicate_refs_ignored']}  "
        "(structural ref check only; NOT semantic grounding)",
        f"Fallback  : failures={fb['failure_cases']}  "
        f"reported_safe={fb['reported_fallback_safe_count']} "
        f"(rate={_fmt(fb['reported_fallback_safe_rate'])})  "
        f"verified_safe=n/a",
    ]
    return "\n".join(lines)
