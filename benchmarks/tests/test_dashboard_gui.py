"""Offscreen GUI tests for the benchmark dashboard (skipped if PyQt6 is missing)."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets")

from PyQt6.QtCore import Qt  # noqa: E402
from PyQt6.QtTest import QTest  # noqa: E402
from PyQt6.QtWidgets import (  # noqa: E402
    QApplication,
    QFileDialog,
    QLabel,
    QPlainTextEdit,
    QScrollArea,
)

from benchmarks.dashboard.presentation import fmt_percentage  # noqa: E402
from benchmarks.dashboard.registry import PredictorEntry, default_registry  # noqa: E402
from benchmarks.dashboard.service import DEFAULT_DATASET, fingerprint_bytes  # noqa: E402
from benchmarks.dashboard.ui import main_window as mw_module  # noqa: E402
from benchmarks.dashboard.ui.main_window import MainWindow  # noqa: E402
from benchmarks.dashboard.ui.theme import STYLESHEET  # noqa: E402
from benchmarks.triage_benchmark.baselines import TriageResult  # noqa: E402


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    app.setStyleSheet(STYLESHEET)
    return app


@pytest.fixture
def make_window(qapp, monkeypatch):
    windows: list[MainWindow] = []
    errors: list[tuple[str, str]] = []
    monkeypatch.setattr(MainWindow, "_show_error", lambda self, title, msg: errors.append((title, msg)))

    def factory(**kwargs) -> MainWindow:
        window = MainWindow(**kwargs)
        window.errors = errors  # type: ignore[attr-defined]
        windows.append(window)
        return window

    yield factory
    for window in windows:
        window._close_requested = True
        if window._thread is not None:
            window._thread.request_cancel()
            window._thread.wait(10000)
        window.close()


def wait_until(predicate, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        QApplication.processEvents()
        if predicate():
            return
        QTest.qWait(10)
    raise AssertionError("timed out waiting for condition")


def run_and_wait(window: MainWindow) -> None:
    QTest.mouseClick(window.run_btn, Qt.MouseButton.LeftButton)
    wait_until(lambda: window._thread is None)


def _dataset(tmp_path: Path, name: str = "ds.jsonl", transform=None, keep=None) -> Path:
    out = []
    for line in DEFAULT_DATASET.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        obj = json.loads(line)
        if keep is not None and not keep(obj):
            continue
        if transform is not None:
            transform(obj)
        out.append(json.dumps(obj))
    path = tmp_path / name
    path.write_text("\n".join(out) + "\n", encoding="utf-8")
    return path


class SlowPredictor:
    name = "slow_test_predictor"

    def __init__(self, delay: float) -> None:
        self.delay = delay

    def predict(self, case_input):
        time.sleep(self.delay)
        return TriageResult(verdict="benign")


def slow_registry(delay: float):
    return [PredictorEntry("slow", "Slow test predictor", lambda: SlowPredictor(delay), True)]


# ------------------------------------------------------------------ startup
def test_startup_defaults(make_window) -> None:
    w = make_window()
    assert w.dataset_box.currentData() == str(DEFAULT_DATASET)
    assert w.selected_split() == "dev"
    assert w.split_buttons["dev"].isChecked()
    assert w.banner.level == "draft"
    assert "pending human review" in w.banner.label.text()
    assert not w.export_btn.isEnabled()
    assert w.run_btn.isEnabled()
    assert w.metrics.cards["accuracy"].value.text() == "-"
    assert w.context_label.text() == "No run yet."
    assert not w.stale_label.isVisible()


def test_ai_triage_entry_is_disabled(make_window) -> None:
    w = make_window()
    ai_idx = next(i for i, e in enumerate(w.registry) if e.id == "ai_triage")
    assert not w.predictor_box.model().item(ai_idx).isEnabled()
    assert w.predictor_box.currentData() == "sigma_only"
    w.predictor_box.setCurrentIndex(ai_idx)  # programmatic selection must still not run
    assert not w.run_btn.isEnabled()


# --------------------------------------------------------------------- run
def test_run_displays_real_report_values(make_window) -> None:
    from benchmarks.dashboard.service import execute_run

    w = make_window()
    run_and_wait(w)
    assert not w.errors
    run = w._run
    assert run is not None and run.config.split == "dev"
    assert w.metrics.cards["accuracy"].value.text() == fmt_percentage(run.report["metrics"]["accuracy"])
    reference = execute_run(DEFAULT_DATASET, default_registry()[0], "dev").report
    for key in (
        "accuracy",
        "precision",
        "recall",
        "coverage",
        "false_positive_rate",
        "false_negative_rate",
    ):
        assert w.metrics.cards[key].value.text() == fmt_percentage(reference["metrics"][key])
    assert w.metrics.cards["latency_median"].value.text().endswith(" ms")
    assert w.metrics.cards["latency_max"].value.text().endswith(" ms")
    cm = reference["confusion_matrix"]
    assert w.confusion.cell_count(0, 0) == cm["tp"]
    assert w.confusion.cell_count(0, 1) == cm["fn"]
    assert w.confusion.cell_count(1, 0) == cm["fp"]
    assert w.confusion.cell_count(1, 1) == cm["tn"]
    assert str(cm["tp"]) in w.confusion.cell_text(0, 0) and "TP" in w.confusion.cell_text(0, 0)
    assert str(cm["fn"]) in w.confusion.cell_text(0, 1) and "FN" in w.confusion.cell_text(0, 1)
    assert str(cm["fp"]) in w.confusion.cell_text(1, 0) and "FP" in w.confusion.cell_text(1, 0)
    assert str(cm["tn"]) in w.confusion.cell_text(1, 1) and "TN" in w.confusion.cell_text(1, 1)
    assert w.cases.model.rowCount() == 12
    assert w.export_btn.isEnabled()
    fp = fingerprint_bytes(DEFAULT_DATASET.read_bytes())
    assert fp in w.context_label.text()
    assert "split dev" in w.context_label.text()


# ------------------------------------------------------------ table/detail
def test_filter_search_and_detail(make_window) -> None:
    w = make_window()
    run_and_wait(w)
    all_ids = w.cases.visible_case_ids()
    assert len(all_ids) == 12
    target = all_ids[0]
    w.cases.search.setText(target.upper())
    assert w.cases.visible_case_ids() == [target]
    assert "Showing 1 of 12" in w.cases.count_label.text()
    w.cases.search.setText("")
    idx = w.cases.outcome_box.findData("correct")
    w.cases.outcome_box.setCurrentIndex(idx)
    correct_ids = w.cases.visible_case_ids()
    assert correct_ids and all(w._rows_by_id[c].outcome == "correct" for c in correct_ids)
    w.cases.outcome_box.setCurrentIndex(0)
    assert len(w.cases.visible_case_ids()) == 12

    assert w.cases.select_case(target)
    views = w.detail.views
    assert "triage-rule" in views["Alert"].toPlainText() or "rules" in views["Alert"].toPlainText()
    assert "ref_id" in views["Evidence"].toPlainText() or "evidence" in views["Evidence"].toPlainText().lower()
    pred = views["Prediction"].toPlainText()
    assert "Sigma-only" in pred or "sigma_only_baseline" in pred
    assert "n/a (not reported by predictor)" in pred
    assert "Explanation:" in pred
    assert "EVALUATOR-ONLY" in views["Ground truth"].toPlainText()


def test_untrusted_text_is_rendered_as_plain_text(make_window, tmp_path) -> None:
    marker = "<b>bold</b><img src=x>\u202e"
    done = {"n": 0}

    def transform(obj):
        if done["n"] == 0 and obj["input"]["alert"]["rules"]:
            obj["input"]["alert"]["rules"][0]["id"] = marker
            obj["input"]["case_id"] = "<i>evil</i>-case"
            done["n"] = 1

    ds = _dataset(tmp_path, "&lt;b&gt;weird.jsonl", transform)
    w = make_window(dataset_choices=[ds])
    run_and_wait(w)
    assert not w.errors, w.errors
    assert w.cases.select_case("<i>evil</i>-case")
    pred = w.detail.views["Prediction"].toPlainText()
    assert "<b>bold</b><img src=x>" in pred  # literal text, not interpreted
    assert "\u202e" not in pred and "\\u202e" in pred
    for view in w.detail.views.values():
        assert isinstance(view, QPlainTextEdit) and view.isReadOnly()
    for label in w.findChildren(QLabel):
        assert label.textFormat() == Qt.TextFormat.PlainText, label.objectName()
    assert "&lt;b&gt;weird.jsonl" in w.context_label.text()


# ------------------------------------------------------------------- stale
def test_changing_selection_marks_results_stale(make_window) -> None:
    w = make_window()
    w.show()
    run_and_wait(w)
    assert not w.stale_label.isVisible() and w.export_btn.isEnabled()
    w.split_buttons["held_out"].setChecked(True)
    assert w.is_stale()
    assert w.stale_label.isVisible()
    assert "STALE" in w.stale_label.text()
    assert not w.export_btn.isEnabled()
    assert w.results.property("stale") is True
    w.split_buttons["dev"].setChecked(True)
    assert not w.stale_label.isVisible() and w.export_btn.isEnabled()
    w.split_buttons["all"].setChecked(True)
    run_and_wait(w)
    assert w._run.config.split == "all"
    assert w.cases.model.rowCount() == 36
    assert not w.is_stale() and w.export_btn.isEnabled()


def test_changing_dataset_marks_results_stale(make_window, tmp_path) -> None:
    other = _dataset(tmp_path, "other.jsonl")
    w = make_window(dataset_choices=[DEFAULT_DATASET, other])
    w.show()
    run_and_wait(w)
    w.dataset_box.setCurrentIndex(1)
    assert w.is_stale() and w.stale_label.isVisible() and not w.export_btn.isEnabled()


# ------------------------------------------------------------------ export
def test_export_json(make_window, tmp_path, monkeypatch) -> None:
    w = make_window()
    run_and_wait(w)
    dest = tmp_path / "result.json"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", staticmethod(lambda *a, **k: (str(dest), "")))
    QTest.mouseClick(w.export_btn, Qt.MouseButton.LeftButton)
    assert not w.errors
    text = dest.read_text(encoding="utf-8")
    data = json.loads(text)
    assert data["dataset"]["sha256_lf_normalized"] == fingerprint_bytes(DEFAULT_DATASET.read_bytes())
    assert data["run"]["split"] == "dev" and data["run"]["predictor"]["id"] == "sigma_only"
    assert data["dataset"]["draft"] is True and data["dataset"]["freeze_verified"] is False
    assert str(DEFAULT_DATASET.parent) not in text and str(Path.home()) not in text


def test_export_failure_shows_error_and_keeps_running(make_window, tmp_path, monkeypatch) -> None:
    w = make_window()
    run_and_wait(w)
    bad = tmp_path / "missing_dir" / "x.json"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", staticmethod(lambda *a, **k: (str(bad), "")))
    QTest.mouseClick(w.export_btn, Qt.MouseButton.LeftButton)
    assert w.errors and w.errors[0][0] == "Export failed"
    assert w.export_btn.isEnabled() and w._run is not None


def test_export_cancelled_dialog_writes_nothing(make_window, tmp_path, monkeypatch) -> None:
    w = make_window()
    run_and_wait(w)
    monkeypatch.setattr(QFileDialog, "getSaveFileName", staticmethod(lambda *a, **k: ("", "")))
    QTest.mouseClick(w.export_btn, Qt.MouseButton.LeftButton)
    assert not w.errors and list(tmp_path.iterdir()) == []


# ------------------------------------------------------------------ errors
def test_invalid_dataset_reports_error_and_keeps_previous_results(make_window, tmp_path) -> None:
    bad = tmp_path / "bad.jsonl"
    bad.write_text("{broken\n", encoding="utf-8")
    w = make_window(dataset_choices=[DEFAULT_DATASET, bad])
    run_and_wait(w)
    previous = w._run
    accuracy = w.metrics.cards["accuracy"].value.text()
    w.dataset_box.setCurrentIndex(1)
    assert w.banner.level == "unknown"
    assert "Nothing is assumed" in w.banner.label.text()
    assert w.is_stale() and not w.export_btn.isEnabled()
    run_and_wait(w)
    assert w.errors and w.errors[-1][0] == "Benchmark run failed"
    assert w._run is previous
    assert w.metrics.cards["accuracy"].value.text() == accuracy
    assert w.is_stale()  # old results stay marked as belonging to the other dataset
    assert w.run_btn.isEnabled()


def test_empty_split_reports_error(make_window, tmp_path) -> None:
    dev_only = _dataset(tmp_path, "dev_only.jsonl", keep=lambda o: o["ground_truth"]["split"] == "dev")
    w = make_window(dataset_choices=[dev_only])
    w.split_buttons["held_out"].setChecked(True)
    run_and_wait(w)
    assert w.errors and "No cases matched" in w.errors[-1][1]
    assert w._run is None and not w.export_btn.isEnabled()


def test_unexpected_worker_exception_is_contained(make_window, monkeypatch) -> None:
    from benchmarks.dashboard.ui import worker

    def boom(*args, **kwargs):
        raise RuntimeError("internal secret detail")

    monkeypatch.setattr(worker, "execute_run", boom)
    w = make_window()
    run_and_wait(w)
    assert w.errors and "Unexpected internal error" in w.errors[0][1]
    assert "secret" not in w.errors[0][1]
    assert w.run_btn.isEnabled() and w._thread is None


def test_browse_adds_and_selects_dataset(make_window, tmp_path, monkeypatch) -> None:
    other = _dataset(tmp_path, "picked.jsonl")
    monkeypatch.setattr(QFileDialog, "getOpenFileName", staticmethod(lambda *a, **k: (str(other), "")))
    w = make_window()
    QTest.mouseClick(w.browse_btn, Qt.MouseButton.LeftButton)
    assert w.dataset_box.currentData() == str(other)
    assert w.banner.level == "draft"


# ------------------------------------------------------- worker / closing
def test_controls_disabled_while_running_and_reenabled(make_window) -> None:
    w = make_window(registry=slow_registry(0.03))
    QTest.mouseClick(w.run_btn, Qt.MouseButton.LeftButton)
    assert w._thread is not None
    assert not w.run_btn.isEnabled() and not w.dataset_box.isEnabled()
    assert not w.export_btn.isEnabled()
    wait_until(lambda: w._thread is None)
    assert w.run_btn.isEnabled() and w._run is not None


def test_close_while_running_stops_worker_cleanly(make_window) -> None:
    w = make_window(registry=slow_registry(0.05))
    w.show()
    QTest.mouseClick(w.run_btn, Qt.MouseButton.LeftButton)
    assert w._thread is not None
    w.close()
    wait_until(lambda: w._thread is None)
    assert not w.isVisible()
    assert w._run is None  # a cancelled run never produces results


def test_close_defers_until_worker_finishes_when_it_cannot_stop(make_window, monkeypatch) -> None:
    monkeypatch.setattr(mw_module, "CLOSE_WAIT_MS", 20)
    w = make_window(registry=slow_registry(0.5))
    w.show()
    QTest.mouseClick(w.run_btn, Qt.MouseButton.LeftButton)
    QTest.qWait(50)  # worker is now blocked inside predict()
    assert w._thread is not None
    w.close()
    assert w.isVisible() and not w.isEnabled()  # close was deferred, thread not destroyed
    wait_until(lambda: w._thread is None and not w.isVisible(), timeout=15)


def test_undefined_metrics_display_na_not_zero(make_window) -> None:
    class AllUncertain:
        name = "all_uncertain"

        def predict(self, case_input):
            return TriageResult(verdict="uncertain")

    reg = [PredictorEntry("unc", "All uncertain", AllUncertain, True)]
    w = make_window(registry=reg)
    run_and_wait(w)
    assert not w.errors
    assert w._run is not None
    assert w._run.report["metrics"]["precision"] is None
    assert w.metrics.cards["precision"].value.text() == "N/A"
    assert w.metrics.cards["precision"].value.text() not in ("0", "0.00%")
    assert "Undefined" in w.metrics.cards["precision"].toolTip()

    report = dict(w._run.report)
    metrics = dict(report["metrics"])
    metrics["false_positive_rate"] = None
    metrics["false_negative_rate"] = None
    report["metrics"] = metrics
    w.metrics.set_report(report)
    assert w.metrics.cards["false_positive_rate"].value.text() == "N/A"
    assert w.metrics.cards["false_negative_rate"].value.text() == "N/A"


def test_confusion_matrix_headers_corner_and_outcome_labels(make_window) -> None:
    assert "QTableCornerButton::section" in STYLESHEET
    w = make_window()
    assert "Actual" in w.confusion.axis_label.text()
    assert "Predicted" in w.confusion.axis_label.text()
    for r in range(w.confusion.table.rowCount()):
        assert "Actual:" in w.confusion.table.verticalHeaderItem(r).text()
    for c in range(w.confusion.table.columnCount()):
        assert "Pred:" in w.confusion.table.horizontalHeaderItem(c).text()

    run_and_wait(w)
    assert "TP · OK" in w.confusion.cell_text(0, 0)
    assert "FN · Wrong" in w.confusion.cell_text(0, 1)
    assert "Uncertain" in w.confusion.cell_text(0, 2)
    assert "Error" in w.confusion.cell_text(0, 3)
    assert "FP · Wrong" in w.confusion.cell_text(1, 0)
    assert "TN · OK" in w.confusion.cell_text(1, 1)
    assert "Uncertain" in w.confusion.cell_text(1, 2)
    assert "Error" in w.confusion.cell_text(1, 3)

    # TP (>0 on dev) and FP (>0 on dev) have distinct background colors
    assert w.confusion.cell_count(0, 0) > 0
    assert w.confusion.cell_count(1, 0) > 0
    tp_bg = w.confusion.table.item(0, 0).background().color().name()
    fp_bg = w.confusion.table.item(1, 0).background().color().name()
    assert tp_bg != fp_bg


def test_cases_table_column_widths_and_selection_contrast(make_window) -> None:
    assert "QTableView::item:selected" in STYLESHEET and "#ffffff" in STYLESHEET
    w = make_window()
    w.show()
    run_and_wait(w)
    header = w.cases.view.horizontalHeader()
    assert not header.stretchLastSection()

    for width, height in ((1280, 800), (1920, 1080)):
        w.resize(width, height)
        QApplication.processEvents()
        QTest.qWait(20)
        viewport_w = w.cases.view.viewport().width()
        latency_w = w.cases.view.columnWidth(7)
        category_w = w.cases.view.columnWidth(2)
        assert latency_w <= 120, f"latency column too wide at {width}x{height}: {latency_w}"
        if viewport_w > 0:
            assert latency_w < viewport_w * 0.2
        assert category_w > latency_w

    target = w.cases.visible_case_ids()[0]
    assert w.cases.select_case(target)
    assert "EVALUATOR-ONLY" in w.detail.views["Ground truth"].toPlainText()


def test_readability_at_1280x800_and_1920x1080(make_window) -> None:
    from PyQt6.QtWidgets import QSplitter

    w = make_window()
    w.show()
    run_and_wait(w)
    assert isinstance(w.centralWidget(), QScrollArea)
    assert len(w.findChildren(QSplitter)) >= 2
    assert w.banner.level == "draft"
    assert w.banner.label.isVisible()

    for width, height in ((1280, 800), (1920, 1080)):
        w.resize(width, height)
        QApplication.processEvents()
        QTest.qWait(20)
        assert w.width() == width and w.height() == height
        for c in range(w.confusion.table.columnCount()):
            assert w.confusion.table.columnWidth(c) >= 74
        assert w.banner.label.isVisible()

    w.split_buttons["held_out"].setChecked(True)
    QApplication.processEvents()
    assert w.is_stale() and w.stale_label.isVisible() and not w.export_btn.isEnabled()


# ---------------------------------------------------------- small displays
def test_layout_is_scrollable_and_fits_small_screens(make_window) -> None:
    w = make_window()
    assert isinstance(w.centralWidget(), QScrollArea)
    assert w.minimumWidth() <= 800 and w.minimumHeight() <= 600
    w.resize(800, 600)
    w.show()
    QApplication.processEvents()
    assert w.width() >= w.minimumWidth()


def test_mocked_integration_run_is_explicitly_labeled_not_real_ai(make_window) -> None:
    from benchmarks.triage_benchmark.reproducibility import (
        EXECUTION_MODE_MOCKED_INTEGRATION,
        RunMetadata,
    )

    class MockOnly:
        name = "test_mock_predictor"
        run_metadata = RunMetadata(execution_mode=EXECUTION_MODE_MOCKED_INTEGRATION)

        def predict(self, case_input):
            return TriageResult(verdict="uncertain")

    reg = [PredictorEntry("mock_only", "Mock only (test)", MockOnly, True)]
    w = make_window(registry=reg)
    run_and_wait(w)
    assert not w.errors
    assert "MOCKED INTEGRATION (NOT REAL AI)" in w.context_label.text()
