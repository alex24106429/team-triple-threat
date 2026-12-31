"""Read-only plain-text case detail view."""

from __future__ import annotations

from PyQt6.QtWidgets import QPlainTextEdit, QTabWidget, QVBoxLayout, QWidget

from ..models import CaseRow, RunResult
from ..presentation import (
    format_alert_text,
    format_evidence_text,
    format_ground_truth_text,
    format_prediction_text,
)
from .theme import plain_label

_TABS = ("Alert", "Evidence", "Prediction", "Ground truth")


def _readonly_view() -> QPlainTextEdit:
    view = QPlainTextEdit()
    view.setReadOnly(True)  # plain text only: untrusted data is never rendered as markup
    view.setUndoRedoEnabled(False)
    view.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
    return view


class CaseDetail(QWidget):
    def __init__(self) -> None:
        super().__init__()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(plain_label("CASE DETAIL", "sectionTitle"))
        self.tabs = QTabWidget()
        self.views: dict[str, QPlainTextEdit] = {}
        for name in _TABS:
            view = _readonly_view()
            self.views[name] = view
            self.tabs.addTab(view, name)
        self.tabs.setTabToolTip(3, "Evaluator-only metadata; never passed to the predictor.")
        layout.addWidget(self.tabs, 1)
        self.clear()

    def clear(self, message: str = "Select a case to see its details.") -> None:
        for view in self.views.values():
            view.setPlainText(message)

    def show_case(self, run: RunResult | None, row: CaseRow | None) -> None:
        if run is None or row is None or row.case_id not in run.cases:
            self.clear()
            return
        case = run.cases[row.case_id]
        self.views["Alert"].setPlainText(format_alert_text(case))
        self.views["Evidence"].setPlainText(format_evidence_text(case))
        self.views["Prediction"].setPlainText(format_prediction_text(row, run.predictor_name))
        self.views["Ground truth"].setPlainText(format_ground_truth_text(case))
