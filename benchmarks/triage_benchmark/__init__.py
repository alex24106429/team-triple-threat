"""Core types, baselines, and evaluator for the Phase 1 triage benchmark."""

from .baselines import SigmaOnlyBaseline, TriagePredictor, TriageResult
from .evaluator import (
    METRIC_DEFINITIONS,
    evaluate_cases,
    format_text_report,
)
from .schema import (
    ALLOWED_CATEGORIES,
    ALLOWED_LABELS,
    ALLOWED_SPLITS,
    ALLOWED_VERDICTS,
    BenchmarkCase,
    DatasetValidationError,
    extract_evidence_ref_ids,
    load_dataset,
    to_predictor_input,
    validate_dataset,
)

__all__ = [
    "ALLOWED_CATEGORIES",
    "ALLOWED_LABELS",
    "ALLOWED_SPLITS",
    "ALLOWED_VERDICTS",
    "BenchmarkCase",
    "DatasetValidationError",
    "METRIC_DEFINITIONS",
    "SigmaOnlyBaseline",
    "TriagePredictor",
    "TriageResult",
    "evaluate_cases",
    "extract_evidence_ref_ids",
    "format_text_report",
    "load_dataset",
    "to_predictor_input",
    "validate_dataset",
]
