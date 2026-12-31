"""Qt-free service layer: load a dataset, run a predictor, return a RunResult.

Classification metrics come straight from
:func:`benchmarks.triage_benchmark.evaluator.evaluate_cases`; nothing is
recomputed here, so results match the CLI for identical inputs (latency is
measured independently per run and may differ).
"""

from __future__ import annotations

import json
import re
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from ..triage_benchmark.baselines import TriagePredictor, TriageResult
from ..triage_benchmark.evaluator import evaluate_cases
from ..triage_benchmark.reproducibility import (
    LiveEvaluationApproval,
    fingerprint_bytes as _core_fingerprint_bytes,
)
from ..triage_benchmark.schema import (
    BenchmarkCase,
    DatasetValidationError,
    validate_case,
    validate_dataset,
)
from .models import DatasetInfo, RunConfig, RunResult, describe_dataset
from .registry import PredictorEntry

BENCHMARKS_DIR = Path(__file__).resolve().parents[1]
DEFAULT_DATASET = BENCHMARKS_DIR / "dataset_v1.jsonl"
DEFAULT_SPLIT = "dev"
VALID_SPLITS = ("dev", "held_out", "all")
MAX_DATASET_BYTES = 50 * 1024 * 1024


class DashboardError(Exception):
    """User-presentable error (bad dataset, empty split, unavailable predictor...)."""


class RunCancelled(BaseException):
    """Raised inside predict() to abort a run.

    Derives from BaseException so the evaluator's ``except Exception`` does not
    swallow it and record a bogus per-case error.
    """


def fingerprint_bytes(raw: bytes) -> str:
    """SHA-256 over the dataset bytes with CRLF normalised to LF.

    Matches the normalisation documented in DATASET_CARD_V1.md.
    """

    return _core_fingerprint_bytes(raw)


def read_dataset(path: str | Path) -> tuple[list[BenchmarkCase], DatasetInfo]:
    """Read *path* once; the fingerprint and the parsed cases share the same bytes."""

    dataset_path = Path(path)
    name = dataset_path.name or str(path)
    try:
        if not dataset_path.is_file():
            raise DashboardError(f"Dataset file not found: {name}")
        if dataset_path.stat().st_size > MAX_DATASET_BYTES:
            raise DashboardError(f"Dataset file is too large (> {MAX_DATASET_BYTES} bytes): {name}")
        raw = dataset_path.read_bytes()
    except OSError as exc:
        raise DashboardError(f"Cannot read dataset {name}: {exc.strerror or exc}") from exc

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DashboardError(f"Dataset {name} is not valid UTF-8: {exc}") from exc

    cases: list[BenchmarkCase] = []
    try:
        for line_no, line in enumerate(re.split(r"\r\n|\r|\n", text), start=1):
            if not line.strip():
                continue
            try:
                payload = json.loads(line)
            except json.JSONDecodeError as exc:
                raise DashboardError(f"{name}:{line_no}: invalid JSON: {exc}") from exc
            cases.append(validate_case(payload, index=line_no))
        validate_dataset(cases)
    except DatasetValidationError as exc:
        raise DashboardError(f"Dataset validation error in {name}: {exc}") from exc

    return cases, describe_dataset(name, fingerprint_bytes(raw), cases)


def inspect_dataset(path: str | Path) -> DatasetInfo:
    """Validate a dataset and return its identity/review summary (no predictor run)."""

    return read_dataset(path)[1]


class _CancellablePredictor:
    """Wrap a predictor so a run can be aborted between cases."""

    def __init__(self, inner: TriagePredictor, cancel_event: threading.Event) -> None:
        self._inner = inner
        self._cancel = cancel_event
        self.name = getattr(inner, "name", inner.__class__.__name__)
        self.run_metadata = getattr(inner, "run_metadata", None)

    def predict(self, case_input: Mapping[str, Any]) -> TriageResult:
        if self._cancel.is_set():
            raise RunCancelled()
        return self._inner.predict(case_input)


def execute_run(
    dataset_path: str | Path,
    entry: PredictorEntry,
    split: str,
    cancel_event: threading.Event | None = None,
    *,
    live_approval: LiveEvaluationApproval | None = None,
) -> RunResult:
    """Run *entry* on *split* of the dataset at *dataset_path*."""

    if split not in VALID_SPLITS:
        raise DashboardError(f"Invalid split {split!r}; expected one of {list(VALID_SPLITS)}")
    if not entry.available or entry.factory is None:
        raise DashboardError(
            f"Predictor '{entry.label}' is not available. {entry.unavailable_reason}".strip()
        )
    if cancel_event is not None and cancel_event.is_set():
        raise RunCancelled()

    cases, info = read_dataset(dataset_path)
    predictor: Any = entry.factory()
    if cancel_event is not None:
        predictor = _CancellablePredictor(predictor, cancel_event)

    dataset_info = {
        "file_name": info.file_name,
        "sha256_lf_normalized": info.sha256_lf_normalized,
    }
    try:
        report = evaluate_cases(
            cases,
            predictor,
            split=split,
            dataset_info=dataset_info,
            live_approval=live_approval,
        )
    except ValueError as exc:
        raise DashboardError(str(exc)) from exc

    return RunResult(
        run_id=uuid.uuid4().hex,
        started_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        config=RunConfig(str(dataset_path), split, entry.id),
        predictor_name=str(report.get("predictor", entry.id)),
        dataset=info,
        report=report,
        cases={c.case_id: c for c in cases},
    )
