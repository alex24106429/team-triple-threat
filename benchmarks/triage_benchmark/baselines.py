"""Predictor interface and deterministic baselines for triage benchmarking.

NOTE: ``SigmaOnlyBaseline`` operates on synthetic alert fixtures stored in the
benchmark dataset.  It does NOT execute or benchmark the live ``sigmatch``
Sigma detection engine.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping, Protocol, runtime_checkable

from .reproducibility import (
    EXECUTION_MODE_OFFLINE_BASELINE,
    ISOLATION_NONE_BASELINE,
    RunMetadata,
)

ALLOWED_RESULT_STATUSES = frozenset({"ok", "timeout", "api_error", "invalid_output"})


@dataclass
class TriageResult:
    """Normalized output returned by a triage predictor for one case."""

    verdict: str
    confidence: float | None = None
    evidence_refs: list[str] = field(default_factory=list)
    explanation: str = ""
    status: str = "ok"
    fallback_safe: bool = False
    error: str | None = None


@runtime_checkable
class TriagePredictor(Protocol):
    """Callable interface implemented by baselines and the future AI triage agent."""

    name: str

    def predict(self, case_input: Mapping[str, Any]) -> TriageResult: ...


class SigmaOnlyBaseline:
    """Deterministic baseline defined in TESTPLAN_TEAMTRIPLETHREAT.md (T4).

    For the binary benchmark, any alert fixture with at least one matched Sigma
    rule is treated as ``malicious``; fixtures with no matched rules are treated
    as ``benign``.  This evaluates the baseline decision rule on synthetic alert
    fixtures and does NOT benchmark the live Sigma detection engine.
    """

    name = "sigma_only_baseline"
    run_metadata = RunMetadata(
        execution_mode=EXECUTION_MODE_OFFLINE_BASELINE,
        evidence_isolation_boundary=ISOLATION_NONE_BASELINE,
    )

    def predict(self, case_input: Mapping[str, Any]) -> TriageResult:
        alert = case_input.get("alert") or {}
        rules = alert.get("rules") or []
        if rules:
            rule_ids = [
                str(r.get("id") or r.get("title") or "unknown")
                for r in rules
                if isinstance(r, Mapping)
            ]
            return TriageResult(
                verdict="malicious",
                confidence=None,
                evidence_refs=[],
                explanation=(
                    "Deterministic Sigma-only baseline: matched rule(s) "
                    + ", ".join(rule_ids)
                ),
                status="ok",
                fallback_safe=False,
            )
        return TriageResult(
            verdict="benign",
            confidence=None,
            evidence_refs=[],
            explanation="Deterministic Sigma-only baseline: no matched Sigma rules.",
            status="ok",
            fallback_safe=False,
        )
