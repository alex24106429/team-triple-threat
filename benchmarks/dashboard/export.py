"""JSON export of a dashboard run (Qt-free).

The export is bound to the exact dataset (file name + fingerprint), split and
predictor of the run it was built from.  Absolute local paths are never
written: only the dataset file name is recorded and any occurrence of the
dataset path, repository root or home directory inside error strings is
replaced by a placeholder.
"""

from __future__ import annotations

import copy
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..triage_benchmark.reproducibility import (
    EXECUTION_MODE_MOCKED_INTEGRATION,
    sanitize_error_message,
    sanitize_run_metadata,
)
from .models import RunResult
from .service import BENCHMARKS_DIR

EXPORT_SCHEMA_VERSION = 1
DRAFT_NOTICE = (
    "Dataset is not verified as frozen (draft or review state unverified); "
    "results are provisional."
)
MOCKED_NOTICE = (
    "MOCKED INTEGRATION RUN ONLY - results were produced with a mock/fake "
    "predictor and are NOT real AI triage measurements."
)


def _scrub_prefixes(run: RunResult) -> list[tuple[str, str]]:
    prefixes: list[tuple[str, str]] = []
    dataset_path = Path(run.config.dataset_path)
    for candidate, placeholder in (
        (str(dataset_path), "<dataset>"),
        (str(dataset_path.resolve()) if dataset_path.exists() else "", "<dataset>"),
        (str(BENCHMARKS_DIR.parent), "<repo>"),
        (str(Path.home()), "<home>"),
    ):
        if candidate:
            prefixes.append((candidate, placeholder))
            prefixes.append((candidate.replace("\\", "/"), placeholder))
    # Longest first so the most specific path is replaced first.
    return sorted(set(prefixes), key=lambda item: len(item[0]), reverse=True)


def _scrub(text: str, prefixes: list[tuple[str, str]]) -> str:
    for prefix, placeholder in prefixes:
        text = text.replace(prefix, placeholder)
    return text


def build_export_payload(run: RunResult) -> dict[str, Any]:
    report = copy.deepcopy(run.report)
    prefixes = _scrub_prefixes(run)
    for entry in report.get("cases", []):
        if isinstance(entry.get("error"), str):
            entry["error"] = sanitize_error_message(_scrub(entry["error"], prefixes))

    run_metadata = sanitize_run_metadata(report.get("run_metadata"))
    is_mocked = run_metadata["execution_mode"] == EXECUTION_MODE_MOCKED_INTEGRATION

    return {
        "export_schema_version": EXPORT_SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "run": {
            "run_id": run.run_id,
            "started_at": run.started_at,
            "split": run.config.split,
            "predictor": {"id": run.config.predictor_id, "name": run.predictor_name},
            "metadata": run_metadata,
        },
        "dataset": run.dataset.to_dict(),
        "draft_notice": DRAFT_NOTICE if run.dataset.is_draft else None,
        "mocked_notice": MOCKED_NOTICE if is_mocked else None,
        "report": report,
    }


def write_json_export(run: RunResult, destination: str | Path) -> None:
    """Atomically write the export; never leaves a partial file behind."""

    payload = build_export_payload(run)
    text = json.dumps(payload, indent=2, allow_nan=False) + "\n"
    dest = Path(destination)
    tmp_name: str | None = None
    try:
        fd, tmp_name = tempfile.mkstemp(
            prefix=dest.name + ".", suffix=".tmp", dir=str(dest.parent or ".")
        )
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        os.replace(tmp_name, dest)
        tmp_name = None
    finally:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
