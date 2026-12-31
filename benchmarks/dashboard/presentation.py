"""Qt-free text formatting. All output is plain text derived from untrusted data."""

from __future__ import annotations

import json
import math
import unicodedata
from typing import Any

from .models import (
    STATE_ALL_REVIEWED,
    STATE_INCOMPLETE,
    STATE_PENDING,
    CaseRow,
    DatasetInfo,
)
from ..triage_benchmark.schema import BenchmarkCase

MAX_TEXT = 20000


def safe_text(value: Any, *, limit: int = MAX_TEXT) -> str:
    """Make untrusted text safe to display.

    Control and format characters (including bidi overrides and zero-width
    characters) other than newline/tab are replaced by visible ``\\uXXXX``
    escapes.  Very long text is truncated with an explicit marker.
    """

    text = str(value)
    truncated = len(text) > limit
    if truncated:
        text = text[:limit]
    out: list[str] = []
    for ch in text:
        if ch in "\n\t":
            out.append(ch)
        elif unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Co", "Cn") or ch in "\u2028\u2029":
            out.append(f"\\u{ord(ch):04x}" if ord(ch) <= 0xFFFF else f"\\U{ord(ch):08x}")
        else:
            out.append(ch)
    if truncated:
        out.append("\n[... truncated for display ...]")
    return "".join(out)


def safe_line(value: Any, *, limit: int = 300) -> str:
    return safe_text(value, limit=limit).replace("\n", " ").replace("\t", " ")


def json_text(value: Any) -> str:
    return safe_text(json.dumps(value, indent=2, ensure_ascii=False, default=str))


NA_TEXT = "N/A"


def fmt_percentage(value: float | None) -> str:
    if value is None or not math.isfinite(value):
        return NA_TEXT
    return f"{value * 100.0:.2f}%"


def fmt_metric(value: float | None) -> str:
    if value is None or not math.isfinite(value):
        return NA_TEXT
    return f"{value:.4f}"


def fmt_latency(value: float | None) -> str:
    if value is None or not math.isfinite(value):
        return NA_TEXT
    return f"{value:.3f} ms"


def banner_for_dataset(info: DatasetInfo | None, error: str | None = None) -> tuple[str, str]:
    """Return ``(level, text)`` for the review/freeze banner."""

    if info is None:
        return (
            "unknown",
            "DATASET STATUS UNKNOWN - the selected dataset could not be validated"
            + (f": {safe_line(error)}" if error else ".")
            + " Nothing is assumed about its review or freeze status.",
        )
    n = info.case_count
    rc = info.review_counts
    fp = f"SHA-256 (LF-normalised) {info.short_fingerprint}..."
    if info.review_state == STATE_INCOMPLETE:
        return (
            "unknown",
            f"REVIEW STATUS INCOMPLETE - {rc['missing']} of {n} cases carry no valid "
            "review_status. Missing metadata does NOT mean reviewed or frozen. "
            f"Freeze not verified. {fp}",
        )
    if info.review_state == STATE_PENDING:
        return (
            "draft",
            f"DRAFT DATASET - {rc['pending_human_review']} of {n} cases pending human review. "
            f"Not finalized; results are provisional. Freeze not verified. {fp}",
        )
    assert info.review_state == STATE_ALL_REVIEWED
    return (
        "info",
        f"All {n} cases are marked 'reviewed', but the dashboard cannot verify a dataset "
        f"freeze. Treat the dataset as not frozen until a final checksum is recorded. {fp}",
    )


def format_alert_text(case: BenchmarkCase) -> str:
    return json_text(case.input_data.get("alert"))


def format_evidence_text(case: BenchmarkCase) -> str:
    return json_text(case.input_data.get("evidence"))


def format_prediction_text(row: CaseRow, predictor_name: str) -> str:
    conf = "n/a (not reported by predictor)" if row.confidence is None else f"{row.confidence:.4f}"
    lines = [
        f"Predictor : {safe_line(predictor_name)}",
        f"Verdict   : {safe_line(row.predicted_verdict)}",
        f"Status    : {safe_line(row.status)}",
        f"Outcome   : {row.outcome} (ground truth: {safe_line(row.ground_truth_label)})",
        f"Confidence: {conf}",
        f"Latency   : {row.latency_ms:.3f} ms (measured in this run)",
        "",
        "Evidence refs reported by predictor (structural check only, not semantic grounding):",
    ]
    if row.evidence_refs:
        for ref in row.evidence_refs:
            tag = "INVALID - not in input.evidence" if ref in row.invalid_evidence_refs else "valid"
            lines.append(f"  - {safe_line(ref)}  [{tag}]")
    else:
        lines.append("  (none reported)")
    fb = row.reported_fallback_safe
    lines += [
        "",
        "Fallback  : "
        + ("n/a (not a failure case)" if fb is None else f"predictor-reported fallback_safe={fb}")
        + "; verified safe fallback: not verified",
    ]
    if row.error:
        lines += ["", "Error:", safe_text(row.error)]
    lines += ["", "Explanation:", safe_text(row.explanation) if row.explanation else "(none)"]
    return "\n".join(lines)


def format_ground_truth_text(case: BenchmarkCase) -> str:
    gt = case.ground_truth
    lines = [
        "EVALUATOR-ONLY METADATA - never passed to the predictor.",
        "",
        f"Label          : {safe_line(gt.get('label'))}",
        f"Split          : {safe_line(gt.get('split'))}",
        f"Category       : {safe_line(gt.get('category'))}",
        f"Variant group  : {safe_line(gt.get('variant_group'))}",
        f"Review status  : {safe_line(gt.get('review_status', 'missing (not reviewed, not frozen)'))}",
        f"Ambiguous      : {safe_line(gt.get('ambiguous', 'not specified'))}",
        f"Prompt injection: {safe_line(gt.get('prompt_injection', 'not specified'))}",
        f"Paired case    : {safe_line(gt.get('paired_case_id', 'none'))}",
        "Expected evidence refs: "
        + (", ".join(safe_line(r) for r in gt.get("expected_evidence_refs", [])) or "(none)"),
        "",
        "Label rationale:",
        safe_text(gt.get("label_rationale", "(none)")),
        "",
        "Safe triage expectation:",
        safe_text(gt.get("safe_triage_expectation", "(none)")),
        "",
        "Notes:",
        safe_text(gt.get("notes", "")),
    ]
    return "\n".join(lines)
