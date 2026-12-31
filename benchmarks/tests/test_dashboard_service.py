"""Qt-free tests for the benchmark dashboard service, export, registry and isolation."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from benchmarks.dashboard import export as export_mod
from benchmarks.dashboard.models import (
    CaseFilter,
    STATE_ALL_REVIEWED,
    STATE_INCOMPLETE,
    STATE_PENDING,
    build_rows,
    row_matches,
)
from benchmarks.dashboard.presentation import (
    banner_for_dataset,
    fmt_latency,
    fmt_metric,
    fmt_percentage,
    safe_text,
)
from benchmarks.dashboard.registry import (
    AI_TRIAGE_ID,
    SIGMA_ONLY_ID,
    PredictorEntry,
    default_registry,
    find_entry,
)
from benchmarks.dashboard.service import (
    BENCHMARKS_DIR,
    DEFAULT_DATASET,
    DEFAULT_SPLIT,
    DashboardError,
    RunCancelled,
    execute_run,
    fingerprint_bytes,
    inspect_dataset,
    read_dataset,
)
from benchmarks.triage_benchmark import cli
from benchmarks.triage_benchmark.baselines import TriageResult
from benchmarks.triage_benchmark.schema import load_dataset

REPO_ROOT = BENCHMARKS_DIR.parent
SIGMA = find_entry(default_registry(), SIGMA_ONLY_ID)


def _write_dataset(tmp_path: Path, transform=None, *, name: str = "ds.jsonl", keep=None) -> Path:
    lines = [ln for ln in DEFAULT_DATASET.read_text(encoding="utf-8").splitlines() if ln.strip()]
    out = []
    for line in lines:
        obj = json.loads(line)
        if keep is not None and not keep(obj):
            continue
        if transform is not None:
            transform(obj)
        out.append(json.dumps(obj))
    path = tmp_path / name
    path.write_text("\n".join(out) + "\n", encoding="utf-8")
    return path


# ------------------------------------------------------------------ defaults
def test_defaults() -> None:
    assert DEFAULT_DATASET.name == "dataset_v1.jsonl"
    assert DEFAULT_SPLIT == "dev"


# ------------------------------------------------------------- CLI parity
@pytest.mark.parametrize("split", ["dev", "held_out", "all"])
def test_classification_results_match_cli(tmp_path: Path, split: str) -> None:
    out = tmp_path / "cli.json"
    assert cli.main(["--dataset", str(DEFAULT_DATASET), "--split", split, "--output", str(out)]) == 0
    cli_report = json.loads(out.read_text(encoding="utf-8"))
    run = execute_run(DEFAULT_DATASET, SIGMA, split)

    def strip_latency(report: dict) -> dict:
        report = json.loads(json.dumps(report))
        report.pop("latency_ms")
        for case in report["cases"]:
            case.pop("latency_ms")
        return report

    assert strip_latency(run.report) == strip_latency(cli_report)


def test_dashboard_reader_matches_core_loader() -> None:
    cases, info = read_dataset(DEFAULT_DATASET)
    core = load_dataset(DEFAULT_DATASET)
    assert [c.case_id for c in cases] == [c.case_id for c in core]
    assert info.case_count == len(core)


# ------------------------------------------------------- fingerprint / bind
def test_fingerprint_is_lf_normalised_and_tied_to_bytes(tmp_path: Path) -> None:
    assert fingerprint_bytes(b"a\r\nb\r\n") == fingerprint_bytes(b"a\nb\n")
    run = execute_run(DEFAULT_DATASET, SIGMA, "dev")
    expected = fingerprint_bytes(DEFAULT_DATASET.read_bytes())
    assert run.dataset.sha256_lf_normalized == expected
    assert run.config.split == "dev" and run.config.predictor_id == SIGMA_ONLY_ID
    assert run.report["split"] == "dev"
    changed = _write_dataset(tmp_path, lambda o: o["ground_truth"].update(notes="changed"))
    assert inspect_dataset(changed).sha256_lf_normalized != expected


# ---------------------------------------------------- review vs freeze status
def test_v1_is_draft_pending_and_freeze_not_verified() -> None:
    info = inspect_dataset(DEFAULT_DATASET)
    assert info.review_state == STATE_PENDING
    assert info.is_draft
    assert info.freeze_status == "not_verified"
    assert info.to_dict()["freeze_verified"] is False
    level, text = banner_for_dataset(info)
    assert level == "draft" and "pending human review" in text


def test_missing_review_metadata_does_not_imply_finalized(tmp_path: Path) -> None:
    path = _write_dataset(tmp_path, lambda o: o["ground_truth"].pop("review_status", None))
    info = inspect_dataset(path)
    assert info.review_state == STATE_INCOMPLETE
    assert info.is_draft
    assert info.freeze_status == "not_verified"
    level, text = banner_for_dataset(info)
    assert level == "unknown" and "does NOT mean reviewed or frozen" in text


def test_all_reviewed_is_still_not_a_verified_freeze(tmp_path: Path) -> None:
    path = _write_dataset(tmp_path, lambda o: o["ground_truth"].update(review_status="reviewed"))
    info = inspect_dataset(path)
    assert info.review_state == STATE_ALL_REVIEWED
    assert not info.is_draft
    assert info.freeze_status == "not_verified"
    assert info.to_dict()["freeze_verified"] is False
    level, text = banner_for_dataset(info)
    assert level == "info" and "cannot verify a dataset freeze" in text


def test_unvalidated_dataset_banner_assumes_nothing() -> None:
    level, text = banner_for_dataset(None, "boom")
    assert level == "unknown" and "Nothing is assumed" in text


# ------------------------------------------------------------------- errors
def test_error_handling(tmp_path: Path) -> None:
    with pytest.raises(DashboardError, match="not found"):
        read_dataset(tmp_path / "missing.jsonl")
    bad = tmp_path / "bad.jsonl"
    bad.write_text("{not json\n", encoding="utf-8")
    with pytest.raises(DashboardError, match="invalid JSON"):
        read_dataset(bad)
    schema_bad = tmp_path / "schema.jsonl"
    schema_bad.write_text('{"input": {}, "ground_truth": {}}\n', encoding="utf-8")
    with pytest.raises(DashboardError, match="validation error"):
        read_dataset(schema_bad)
    empty = tmp_path / "empty.jsonl"
    empty.write_text("", encoding="utf-8")
    with pytest.raises(DashboardError):
        read_dataset(empty)
    binary = tmp_path / "bin.jsonl"
    binary.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(DashboardError, match="UTF-8"):
        read_dataset(binary)
    with pytest.raises(DashboardError, match="Invalid split"):
        execute_run(DEFAULT_DATASET, SIGMA, "nope")


def test_empty_split_is_reported(tmp_path: Path) -> None:
    dev_only = _write_dataset(tmp_path, keep=lambda o: o["ground_truth"]["split"] == "dev")
    with pytest.raises(DashboardError, match="No cases matched"):
        execute_run(dev_only, SIGMA, "held_out")


def test_ai_triage_is_unavailable_and_never_runs() -> None:
    entry = find_entry(default_registry(), AI_TRIAGE_ID)
    assert entry is not None and not entry.available and entry.factory is None
    with pytest.raises(DashboardError, match="not available"):
        execute_run(DEFAULT_DATASET, entry, "dev")
    assert [e.id for e in default_registry() if e.available] == [SIGMA_ONLY_ID]


def test_cancel_aborts_without_recording_fake_errors() -> None:
    event = threading.Event()
    event.set()
    with pytest.raises(RunCancelled):
        execute_run(DEFAULT_DATASET, SIGMA, "dev", event)


# ------------------------------------------------------------------- export
def test_export_is_bound_to_run_and_has_no_absolute_paths(tmp_path: Path) -> None:
    run = execute_run(DEFAULT_DATASET, SIGMA, "held_out")
    dest = tmp_path / "out.json"
    export_mod.write_json_export(run, dest)
    text = dest.read_text(encoding="utf-8")
    data = json.loads(text)
    assert data["run"]["split"] == "held_out"
    assert data["run"]["predictor"]["id"] == SIGMA_ONLY_ID
    assert data["dataset"]["file_name"] == "dataset_v1.jsonl"
    assert data["dataset"]["sha256_lf_normalized"] == run.dataset.sha256_lf_normalized
    assert data["dataset"]["draft"] is True and data["dataset"]["freeze_verified"] is False
    assert data["draft_notice"]
    assert data["report"]["counts"]["total_cases"] == 24
    assert str(BENCHMARKS_DIR) not in text and str(REPO_ROOT) not in text
    assert str(Path.home()) not in text
    assert list(tmp_path.glob("*.tmp")) == []


def test_export_scrubs_local_paths_from_error_strings(tmp_path: Path) -> None:
    ds = _write_dataset(tmp_path)

    class Boom:
        name = "boom"

        def predict(self, case_input):
            raise RuntimeError(f"cannot open {ds}")

    entry = PredictorEntry("boom", "Boom", Boom, True)
    run = execute_run(ds, entry, "dev")
    assert str(ds) in run.report["cases"][0]["error"]  # in-memory value untouched
    payload = export_mod.build_export_payload(run)
    errors = [c["error"] for c in payload["report"]["cases"]]
    assert all(str(tmp_path) not in e and "<dataset>" in e for e in errors)


def test_export_write_failure_raises_and_leaves_nothing(tmp_path: Path) -> None:
    run = execute_run(DEFAULT_DATASET, SIGMA, "dev")
    with pytest.raises(OSError):
        export_mod.write_json_export(run, tmp_path / "no_such_dir" / "out.json")
    assert list(tmp_path.iterdir()) == []


# ---------------------------------------------------- filters / presentation
def test_row_filters() -> None:
    run = execute_run(DEFAULT_DATASET, SIGMA, "dev")
    rows = build_rows(run.report)
    assert len(rows) == 12
    some = rows[0]
    assert [r for r in rows if row_matches(r, CaseFilter(text=some.case_id.upper()))] == [some]
    wrong = [r for r in rows if row_matches(r, CaseFilter(outcome="incorrect"))]
    assert all(r.outcome == "incorrect" for r in wrong)
    assert not [r for r in rows if row_matches(r, CaseFilter(verdict="nonexistent"))]
    assert len([r for r in rows if row_matches(r, CaseFilter())]) == 12


def test_metric_and_latency_formatting() -> None:
    assert fmt_percentage(0.5) == "50.00%"
    assert fmt_percentage(1.0) == "100.00%"
    assert fmt_percentage(0.0) == "0.00%"
    assert fmt_percentage(0.3333) == "33.33%"
    assert fmt_percentage(None) == "N/A"
    assert fmt_percentage(float("nan")) == "N/A"
    assert fmt_percentage(float("inf")) == "N/A"

    assert fmt_metric(0.5) == "0.5000"
    assert fmt_metric(None) == "N/A"
    assert fmt_metric(float("nan")) == "N/A"

    assert fmt_latency(1.23456) == "1.235 ms"
    assert fmt_latency(0.0) == "0.000 ms"
    assert fmt_latency(None) == "N/A"
    assert fmt_latency(float("nan")) == "N/A"


def test_safe_text_escapes_controls_and_bidi_and_truncates() -> None:
    out = safe_text("a\u202eb\x1b[31mc\u200bd\ne")
    assert "\u202e" not in out and "\x1b" not in out and "\u200b" not in out
    assert "\\u202e" in out and "\\u001b" in out and "\n" in out
    assert "<b>" in safe_text("<b>x</b>")  # markup is kept verbatim, not interpreted
    assert "truncated" in safe_text("x" * 50, limit=10)


def test_failed_predictor_results_are_not_fabricated(tmp_path: Path) -> None:
    class Bad:
        name = "bad"

        def predict(self, case_input):
            return TriageResult(verdict="malicious", status="timeout")

    run = execute_run(DEFAULT_DATASET, PredictorEntry("bad", "Bad", Bad, True), "dev")
    assert run.report["counts"]["error"] == 12
    assert {r.outcome for r in build_rows(run.report)} == {"error"}


# ---------------------------------------------------------------- isolation
def _run_py(code: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-c", code], cwd=REPO_ROOT, capture_output=True, text=True, timeout=120
    )


def test_core_and_qt_free_dashboard_modules_do_not_import_pyqt6() -> None:
    code = (
        "import sys\n"
        "import benchmarks.triage_benchmark.cli\n"
        "import benchmarks.dashboard, benchmarks.dashboard.service, benchmarks.dashboard.export\n"
        "import benchmarks.dashboard.registry, benchmarks.dashboard.models\n"
        "import benchmarks.dashboard.presentation\n"
        "bad = [m for m in sys.modules if m.split('.')[0] in ('PyQt6', 'PyQt5', 'PySide6')]\n"
        "assert not bad, bad\n"
    )
    result = _run_py(code)
    assert result.returncode == 0, result.stderr


def test_dashboard_does_not_import_production_components() -> None:
    import ast

    forbidden = ("sigmatch", "kestrel", "installer")
    offenders = []
    for path in (BENCHMARKS_DIR / "dashboard").rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            offenders += [(path.name, n) for n in names if n.split(".")[0].startswith(forbidden)]
    assert offenders == []


def test_dashboard_has_no_network_or_extra_dependency_imports() -> None:
    import ast

    banned = {"requests", "urllib", "http", "socket", "httpx", "aiohttp", "openai", "google"}
    found = []
    for path in (BENCHMARKS_DIR / "dashboard").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                found += [a.name for a in node.names if a.name.split(".")[0] in banned]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                if node.module.split(".")[0] in banned:
                    found.append(node.module)
    assert found == []


def test_main_without_pyqt6_exits_with_code_3() -> None:
    code = (
        "import sys\n"
        "sys.modules['PyQt6'] = None\n"
        "from benchmarks.dashboard.__main__ import _run\n"
        "raise SystemExit(_run())\n"
    )
    result = _run_py(code)
    assert result.returncode == 3
    assert "PyQt6 is required" in result.stderr
