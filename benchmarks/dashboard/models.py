"""Qt-free data models for the benchmark dashboard."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from ..triage_benchmark.schema import BenchmarkCase

REVIEW_PENDING = "pending_human_review"
REVIEW_REVIEWED = "reviewed"

# Review states of a dataset as derived from per-case ``review_status``.
STATE_PENDING = "pending_review"
STATE_INCOMPLETE = "review_metadata_incomplete"
STATE_ALL_REVIEWED = "all_cases_marked_reviewed"

# The dashboard has no way of verifying a dataset freeze (a recorded, final
# checksum that was signed off after review).  Therefore the freeze status is
# always "not_verified": missing or complete review metadata never implies that
# a dataset is finalized.
FREEZE_NOT_VERIFIED = "not_verified"
FREEZE_NOTE = (
    "The dashboard cannot verify a dataset freeze. A dataset is only frozen "
    "after independent human review and recording of a final checksum "
    "(see DATASET_CARD_V1.md)."
)


@dataclass(frozen=True)
class DatasetInfo:
    """Identity and review metadata of the exact dataset bytes that were read."""

    file_name: str
    sha256_lf_normalized: str
    case_count: int
    split_counts: Mapping[str, int]
    review_counts: Mapping[str, int]
    review_state: str
    freeze_status: str = FREEZE_NOT_VERIFIED

    @property
    def is_draft(self) -> bool:
        """True unless every case is explicitly marked reviewed."""

        return self.review_state != STATE_ALL_REVIEWED

    @property
    def short_fingerprint(self) -> str:
        return self.sha256_lf_normalized[:12]

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_name": self.file_name,
            "sha256_lf_normalized": self.sha256_lf_normalized,
            "case_count": self.case_count,
            "split_counts": dict(self.split_counts),
            "review_status_counts": dict(self.review_counts),
            "review_state": self.review_state,
            "draft": self.is_draft,
            "freeze_status": self.freeze_status,
            "freeze_verified": False,
            "freeze_note": FREEZE_NOTE,
        }


def describe_dataset(
    file_name: str, fingerprint: str, cases: Sequence[BenchmarkCase]
) -> DatasetInfo:
    """Summarise review metadata without assuming anything about missing fields."""

    review_counts = {REVIEW_PENDING: 0, REVIEW_REVIEWED: 0, "missing": 0}
    split_counts: dict[str, int] = {}
    for case in cases:
        status = case.ground_truth.get("review_status")
        if status == REVIEW_PENDING:
            review_counts[REVIEW_PENDING] += 1
        elif status == REVIEW_REVIEWED:
            review_counts[REVIEW_REVIEWED] += 1
        else:
            review_counts["missing"] += 1
        split_counts[case.split] = split_counts.get(case.split, 0) + 1

    if review_counts["missing"] > 0:
        state = STATE_INCOMPLETE
    elif review_counts[REVIEW_PENDING] > 0:
        state = STATE_PENDING
    else:
        state = STATE_ALL_REVIEWED
    return DatasetInfo(
        file_name=file_name,
        sha256_lf_normalized=fingerprint,
        case_count=len(cases),
        split_counts=split_counts,
        review_counts=review_counts,
        review_state=state,
    )


@dataclass(frozen=True)
class RunConfig:
    """The selection a run was (or would be) executed with."""

    dataset_path: str
    split: str
    predictor_id: str


@dataclass
class RunResult:
    """One completed run, bound to the exact dataset/split/predictor used."""

    run_id: str
    started_at: str
    config: RunConfig
    predictor_name: str
    dataset: DatasetInfo
    report: dict[str, Any]
    cases: dict[str, BenchmarkCase] = field(default_factory=dict)


@dataclass(frozen=True)
class CaseRow:
    """Flattened per-case result for the results table."""

    case_id: str
    split: str
    category: str
    ground_truth_label: str
    predicted_verdict: str
    outcome: str  # correct | incorrect | uncertain | error
    status: str
    latency_ms: float
    confidence: float | None
    explanation: str
    evidence_refs: tuple[str, ...]
    invalid_evidence_refs: tuple[str, ...]
    reported_fallback_safe: bool | None
    error: str | None


def classify_outcome(entry: Mapping[str, Any]) -> str:
    verdict = entry.get("predicted_verdict")
    if entry.get("status") != "ok" or verdict == "error":
        return "error"
    if verdict == "uncertain":
        return "uncertain"
    return "correct" if entry.get("correct") else "incorrect"


def build_rows(report: Mapping[str, Any]) -> list[CaseRow]:
    rows: list[CaseRow] = []
    for entry in report.get("cases", []):
        rows.append(
            CaseRow(
                case_id=str(entry.get("case_id", "")),
                split=str(entry.get("split", "")),
                category=str(entry.get("category", "")),
                ground_truth_label=str(entry.get("ground_truth_label", "")),
                predicted_verdict=str(entry.get("predicted_verdict", "")),
                outcome=classify_outcome(entry),
                status=str(entry.get("status", "")),
                latency_ms=float(entry.get("latency_ms") or 0.0),
                confidence=entry.get("confidence"),
                explanation=str(entry.get("explanation", "")),
                evidence_refs=tuple(entry.get("evidence_refs") or ()),
                invalid_evidence_refs=tuple(entry.get("invalid_evidence_refs") or ()),
                reported_fallback_safe=entry.get("reported_fallback_safe"),
                error=entry.get("error"),
            )
        )
    return rows


@dataclass(frozen=True)
class CaseFilter:
    """Filter state for the results table. Empty string means "any"."""

    text: str = ""
    verdict: str = ""
    category: str = ""
    outcome: str = ""
    status: str = ""


def row_matches(row: CaseRow, flt: CaseFilter) -> bool:
    if flt.verdict and row.predicted_verdict != flt.verdict:
        return False
    if flt.category and row.category != flt.category:
        return False
    if flt.outcome and row.outcome != flt.outcome:
        return False
    if flt.status and row.status != flt.status:
        return False
    needle = flt.text.strip().casefold()
    if needle:
        haystack = " ".join(
            (
                row.case_id,
                row.category,
                row.ground_truth_label,
                row.predicted_verdict,
                row.status,
                row.explanation,
            )
        ).casefold()
        if needle not in haystack:
            return False
    return True
