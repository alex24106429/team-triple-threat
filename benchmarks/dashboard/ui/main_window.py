"""Main window of the standalone Kestrel Benchmark Dashboard."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Sequence

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QCloseEvent, QGuiApplication
from PyQt6.QtWidgets import (
    QButtonGroup,
    QComboBox,
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QRadioButton,
    QScrollArea,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from ..export import write_json_export
from ..models import CaseRow, DatasetInfo, RunConfig, RunResult, build_rows
from ..presentation import safe_line
from ..registry import PredictorEntry, default_registry, find_entry
from ..service import (
    BENCHMARKS_DIR,
    DEFAULT_DATASET,
    DEFAULT_SPLIT,
    DashboardError,
    inspect_dataset,
)
from .banner import StatusBanner
from .case_detail import CaseDetail
from .cases_table import CasesPanel
from .confusion_widget import ConfusionWidget
from .metrics_panel import MetricsPanel
from .theme import plain_label, set_dynamic_property
from .worker import RunThread

log = logging.getLogger(__name__)

SPLIT_LABELS = (("dev", "Development"), ("held_out", "Held-out"), ("all", "All"))
CLOSE_WAIT_MS = 3000


def _discover_datasets() -> list[Path]:
    found = [DEFAULT_DATASET]
    found += sorted(p for p in BENCHMARKS_DIR.glob("dataset_*.jsonl") if p != DEFAULT_DATASET)
    return [p for p in found if p.is_file()] or [DEFAULT_DATASET]


class MainWindow(QMainWindow):
    def __init__(
        self,
        *,
        registry: Sequence[PredictorEntry] | None = None,
        dataset_choices: Sequence[Path] | None = None,
    ) -> None:
        super().__init__()
        self.setWindowTitle("Kestrel Benchmark Dashboard")
        self.registry = list(registry) if registry is not None else default_registry()
        self._run: RunResult | None = None
        self._rows_by_id: dict[str, CaseRow] = {}
        self._thread: RunThread | None = None
        self._close_requested = False

        self._build_ui()
        for path in dataset_choices if dataset_choices is not None else _discover_datasets():
            self._add_dataset_choice(Path(path))
        self._fit_to_screen()
        self._on_config_changed()

    # ------------------------------------------------------------------ UI
    def _build_ui(self) -> None:
        content = QWidget()
        root = QVBoxLayout(content)
        root.setContentsMargins(12, 10, 12, 8)
        root.setSpacing(8)

        root.addWidget(plain_label("KESTREL BENCHMARK DASHBOARD", "title"))
        root.addWidget(
            plain_label(
                "Offline triage benchmark on synthetic alert fixtures | no external API calls | "
                "does not benchmark the live Sigma engine",
                "subtitle",
                wrap=True,
            )
        )
        self.banner = StatusBanner()
        root.addWidget(self.banner.label)

        # Controls
        controls = QGridLayout()
        controls.setHorizontalSpacing(8)
        controls.setVerticalSpacing(6)
        self.dataset_box = QComboBox()
        self.dataset_box.setMinimumContentsLength(18)
        self.dataset_box.setSizeAdjustPolicy(
            QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon
        )
        self.browse_btn = QPushButton("Browse...")
        self.split_group = QButtonGroup(self)
        split_row = QHBoxLayout()
        self.split_buttons: dict[str, QRadioButton] = {}
        for key, label in SPLIT_LABELS:
            btn = QRadioButton(label)
            self.split_group.addButton(btn)
            self.split_buttons[key] = btn
            split_row.addWidget(btn)
        split_row.addStretch(1)
        self.split_buttons[DEFAULT_SPLIT].setChecked(True)

        self.predictor_box = QComboBox()
        for idx, entry in enumerate(self.registry):
            self.predictor_box.addItem(entry.label, entry.id)
            if not entry.available:
                self.predictor_box.model().item(idx).setEnabled(False)  # type: ignore[attr-defined]
                self.predictor_box.setItemData(
                    idx, entry.unavailable_reason, Qt.ItemDataRole.ToolTipRole
                )
        first_available = next((i for i, e in enumerate(self.registry) if e.available), 0)
        self.predictor_box.setCurrentIndex(first_available)

        self.run_btn = QPushButton("Run benchmark")
        self.run_btn.setObjectName("primary")
        self.export_btn = QPushButton("Export JSON")
        self.export_btn.setEnabled(False)

        controls.addWidget(plain_label("Dataset", "muted"), 0, 0)
        controls.addWidget(self.dataset_box, 0, 1)
        controls.addWidget(self.browse_btn, 0, 2)
        controls.addWidget(plain_label("Split", "muted"), 0, 3)
        controls.addLayout(split_row, 0, 4)
        controls.addWidget(plain_label("Predictor", "muted"), 1, 0)
        controls.addWidget(self.predictor_box, 1, 1)
        controls.addWidget(self.run_btn, 1, 3)
        controls.addWidget(self.export_btn, 1, 4)
        controls.setColumnStretch(1, 1)
        controls.setColumnStretch(4, 1)
        root.addLayout(controls)

        self.stale_label = plain_label("", "staleBanner", wrap=True)
        self.stale_label.setVisible(False)
        root.addWidget(self.stale_label)
        self.context_label = plain_label("No run yet.", "runContext", wrap=True)
        root.addWidget(self.context_label)

        # Results area
        self.results = QWidget()
        results_layout = QVBoxLayout(self.results)
        results_layout.setContentsMargins(0, 0, 0, 0)
        self.metrics = MetricsPanel()
        self.confusion = ConfusionWidget()
        self.cases = CasesPanel()
        self.detail = CaseDetail()

        left = QWidget()
        left_layout = QVBoxLayout(left)
        left_layout.setContentsMargins(0, 0, 6, 0)
        left_layout.addWidget(self.metrics)
        left_layout.addWidget(self.confusion)
        left_layout.addStretch(1)
        left_scroll = QScrollArea()
        left_scroll.setWidgetResizable(True)
        left_scroll.setWidget(left)
        left_scroll.setMinimumWidth(410)

        right = QSplitter(Qt.Orientation.Vertical)
        right.addWidget(self.cases)
        right.addWidget(self.detail)
        right.setStretchFactor(0, 3)
        right.setStretchFactor(1, 2)
        right.setSizes([320, 220])

        main_split = QSplitter(Qt.Orientation.Horizontal)
        main_split.addWidget(left_scroll)
        main_split.addWidget(right)
        main_split.setStretchFactor(0, 0)
        main_split.setStretchFactor(1, 1)
        main_split.setSizes([440, 810])
        main_split.setMinimumHeight(420)
        results_layout.addWidget(main_split)
        root.addWidget(self.results, 1)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setWidget(content)
        self.setCentralWidget(scroll)
        self.statusBar().showMessage("Ready.")

        self.browse_btn.clicked.connect(self._on_browse)
        self.run_btn.clicked.connect(self._on_run)
        self.export_btn.clicked.connect(self._on_export)
        self.dataset_box.currentIndexChanged.connect(self._on_config_changed)
        self.predictor_box.currentIndexChanged.connect(self._on_config_changed)
        self.split_group.buttonToggled.connect(lambda *_: self._on_config_changed())
        self.cases.case_selected.connect(self._on_case_selected)

    def _fit_to_screen(self) -> None:
        self.setMinimumSize(720, 520)
        screen = QGuiApplication.primaryScreen()
        width, height = 1280, 800
        if screen is not None:
            avail = screen.availableGeometry()
            width = min(width, int(avail.width() * 0.95))
            height = min(height, int(avail.height() * 0.92))
        self.resize(max(width, 720), max(height, 520))

    # ------------------------------------------------------ configuration
    def _add_dataset_choice(self, path: Path) -> None:
        label = path.name
        existing = [self.dataset_box.itemText(i) for i in range(self.dataset_box.count())]
        if label in existing:
            label = f"{path.name} ({path.parent.name})"
        self.dataset_box.blockSignals(True)
        self.dataset_box.addItem(safe_line(label), str(path))
        self.dataset_box.setItemData(
            self.dataset_box.count() - 1, str(path), Qt.ItemDataRole.ToolTipRole
        )
        self.dataset_box.blockSignals(False)

    def selected_split(self) -> str:
        for key, btn in self.split_buttons.items():
            if btn.isChecked():
                return key
        return DEFAULT_SPLIT

    def current_config(self) -> RunConfig:
        return RunConfig(
            dataset_path=str(self.dataset_box.currentData() or ""),
            split=self.selected_split(),
            predictor_id=str(self.predictor_box.currentData() or ""),
        )

    def _selected_entry(self) -> PredictorEntry | None:
        return find_entry(self.registry, self.current_config().predictor_id)

    def _on_browse(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Select benchmark dataset", str(BENCHMARKS_DIR), "JSONL datasets (*.jsonl);;All files (*)"
        )
        if not path:
            return
        self._add_dataset_choice(Path(path))
        self.dataset_box.setCurrentIndex(self.dataset_box.count() - 1)

    def _on_config_changed(self) -> None:
        self._refresh_dataset_banner()
        self._update_stale_state()
        self._update_controls()

    def _refresh_dataset_banner(self) -> None:
        path = self.current_config().dataset_path
        if not path:
            self.banner.set_dataset(None, "No dataset selected.")
            return
        try:
            info: DatasetInfo | None = inspect_dataset(path)
            error = None
        except DashboardError as exc:
            info, error = None, str(exc)
        self.banner.set_dataset(info, error)

    # ------------------------------------------------------------- stale
    def is_stale(self) -> bool:
        return self._run is not None and self._run.config != self.current_config()

    def _describe(self, cfg: RunConfig) -> str:
        entry = find_entry(self.registry, cfg.predictor_id)
        predictor = entry.label if entry else cfg.predictor_id
        return f"{safe_line(Path(cfg.dataset_path).name)} / {cfg.split} / {safe_line(predictor)}"

    def _update_stale_state(self) -> None:
        stale = self.is_stale()
        if stale and self._run is not None:
            self.stale_label.setText(
                "STALE RESULTS - the results below were produced for "
                f"[{self._describe(self._run.config)}], not for the current selection "
                f"[{self._describe(self.current_config())}]. Press 'Run benchmark' to refresh."
            )
        self.stale_label.setVisible(stale)
        set_dynamic_property(self.results, "stale", stale)

    def _update_controls(self) -> None:
        running = self._thread is not None
        entry = self._selected_entry()
        self.run_btn.setEnabled(
            not running and entry is not None and entry.available
            and bool(self.current_config().dataset_path)
        )
        self.export_btn.setEnabled(not running and self._run is not None and not self.is_stale())
        for widget in (self.dataset_box, self.predictor_box, self.browse_btn, *self.split_buttons.values()):
            widget.setEnabled(not running)

    # --------------------------------------------------------------- run
    def _on_run(self) -> None:
        if self._thread is not None:
            return
        entry = self._selected_entry()
        cfg = self.current_config()
        if entry is None or not entry.available:
            self._show_error("Predictor unavailable", entry.unavailable_reason if entry else "No predictor selected.")
            return
        self._thread = RunThread(cfg.dataset_path, entry, cfg.split)
        self._thread.succeeded.connect(self._on_succeeded)
        self._thread.failed.connect(self._on_failed)
        self._thread.cancelled.connect(self._on_cancelled)
        self._thread.finished.connect(self._on_thread_finished)
        self._update_controls()
        self.statusBar().showMessage(f"Running {self._describe(cfg)} ...")
        self._thread.start()

    def _on_succeeded(self, result: RunResult) -> None:
        if self._close_requested:
            return
        self._run = result
        rows = build_rows(result.report)
        self._rows_by_id = {r.case_id: r for r in rows}
        self.metrics.set_report(result.report)
        self.confusion.set_report(result.report)
        self.cases.set_rows(rows)
        self.detail.clear()
        self.banner.set_dataset(result.dataset)
        meta = result.report.get("run_metadata") or {}
        mode = str(meta.get("execution_mode") or "offline_baseline")
        mode_tag = (
            " | MOCKED INTEGRATION (NOT REAL AI)"
            if mode == "mocked_integration"
            else (f" | mode {safe_line(mode)}" if mode != "offline_baseline" else "")
        )
        self.context_label.setText(
            f"Displayed run: predictor {safe_line(result.predictor_name)}{mode_tag} | dataset "
            f"{safe_line(result.dataset.file_name)} | SHA-256 (LF-normalised) "
            f"{result.dataset.sha256_lf_normalized} | split {result.config.split} | "
            f"{result.report['counts']['total_cases']} cases | {result.started_at}"
        )
        self.statusBar().showMessage(
            f"Finished: {self._describe(result.config)} "
            f"({result.report['counts']['total_cases']} cases)."
        )
        self._update_stale_state()
        self._update_controls()

    def _on_failed(self, message: str) -> None:
        if self._close_requested:
            return
        self.statusBar().showMessage("Run failed; previous results (if any) are unchanged.")
        self._show_error("Benchmark run failed", message)

    def _on_cancelled(self) -> None:
        self.statusBar().showMessage("Run cancelled.")

    def _on_thread_finished(self) -> None:
        self._release_thread()
        if self._close_requested:
            self.close()
            return
        self._update_stale_state()
        self._update_controls()

    def _release_thread(self) -> None:
        thread, self._thread = self._thread, None
        if thread is not None:
            for sig in (thread.succeeded, thread.failed, thread.cancelled, thread.finished):
                try:
                    sig.disconnect()
                except TypeError:
                    pass
            thread.deleteLater()

    # ------------------------------------------------------------ detail
    def _on_case_selected(self, case_id: str) -> None:
        if not case_id or self._run is None:
            self.detail.clear()
            return
        self.detail.show_case(self._run, self._rows_by_id.get(case_id))

    # ------------------------------------------------------------ export
    def _on_export(self) -> None:
        run = self._run
        if run is None or self.is_stale():
            return
        default_name = f"kestrel_benchmark_{run.config.predictor_id}_{run.config.split}.json"
        path, _ = QFileDialog.getSaveFileName(
            self, "Export benchmark results", default_name, "JSON (*.json)"
        )
        if not path:
            return
        try:
            write_json_export(run, path)
        except (OSError, ValueError) as exc:
            self._show_error("Export failed", f"Could not write {Path(path).name}: {exc}")
            return
        self.statusBar().showMessage(f"Exported results to {safe_line(Path(path).name)}.")

    # ------------------------------------------------------------ dialogs
    def _show_error(self, title: str, message: str) -> None:
        box = QMessageBox(self)
        box.setIcon(QMessageBox.Icon.Warning)
        box.setTextFormat(Qt.TextFormat.PlainText)
        box.setWindowTitle(title)
        box.setText(message)
        box.exec()

    # ------------------------------------------------------------- close
    def closeEvent(self, event: QCloseEvent) -> None:  # noqa: N802 (Qt API)
        thread = self._thread
        if thread is None or not thread.isRunning():
            self._release_thread()
            event.accept()
            return
        self._close_requested = True
        thread.request_cancel()
        if thread.wait(CLOSE_WAIT_MS):
            self._release_thread()
            event.accept()
            return
        # The worker is still inside predictor.predict(): never destroy a running
        # QThread. Stay open (disabled) and close once the thread has finished.
        self.setEnabled(False)
        self.statusBar().showMessage("Waiting for the benchmark worker to stop before closing...")
        event.ignore()
