"""Predictor registry for the dashboard (Qt-free).

Only predictors that really exist are runnable.  The AI triage entry is a
disabled placeholder: it has no factory, so no AI result can ever be produced
or displayed until a real ``TriagePredictor`` is registered here.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from ..triage_benchmark.baselines import SigmaOnlyBaseline, TriagePredictor

SIGMA_ONLY_ID = "sigma_only"
AI_TRIAGE_ID = "ai_triage"


@dataclass(frozen=True)
class PredictorEntry:
    id: str
    label: str
    factory: Callable[[], TriagePredictor] | None
    available: bool
    unavailable_reason: str = ""


def default_registry() -> list[PredictorEntry]:
    return [
        PredictorEntry(
            id=SIGMA_ONLY_ID,
            label="Sigma-only baseline (offline)",
            factory=SigmaOnlyBaseline,
            available=True,
        ),
        PredictorEntry(
            id=AI_TRIAGE_ID,
            label="AI triage (not available)",
            factory=None,
            available=False,
            unavailable_reason=(
                "Not integrated yet - no results available. A real "
                "TriagePredictor implementation must be registered first."
            ),
        ),
    ]


def find_entry(registry: list[PredictorEntry], predictor_id: str) -> PredictorEntry | None:
    for entry in registry:
        if entry.id == predictor_id:
            return entry
    return None
