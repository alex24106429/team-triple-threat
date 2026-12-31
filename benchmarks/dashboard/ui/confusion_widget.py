"""Confusion matrix including uncertain/error columns."""

from __future__ import annotations

from typing import Any, Mapping

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QBrush, QColor
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QHeaderView,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from .theme import plain_label

COLUMNS = ("Pred:\nMalicious", "Pred:\nBenign", "Pred:\nUncertain", "Pred:\nError")
ROWS = ("Actual:\nMalicious", "Actual:\nBenign")

# (row, column) -> (report_key, short_label, outcome_kind, description)
CELL_SPECS: dict[tuple[int, int], tuple[str, str, str, str]] = {
    (0, 0): (
        "tp",
        "TP · OK",
        "correct",
        "True Positive (correct): actual malicious predicted malicious",
    ),
    (0, 1): (
        "fn",
        "FN · Wrong",
        "incorrect",
        "False Negative (incorrect): actual malicious predicted benign",
    ),
    (0, 2): (
        "uncertain_on_malicious",
        "Uncertain",
        "uncertain",
        "Non-correct: actual malicious predicted uncertain",
    ),
    (0, 3): (
        "error_on_malicious",
        "Error",
        "error",
        "Non-correct: actual malicious resulted in error",
    ),
    (1, 0): (
        "fp",
        "FP · Wrong",
        "incorrect",
        "False Positive (incorrect): actual benign predicted malicious",
    ),
    (1, 1): (
        "tn",
        "TN · OK",
        "correct",
        "True Negative (correct): actual benign predicted benign",
    ),
    (1, 2): (
        "uncertain_on_benign",
        "Uncertain",
        "uncertain",
        "Non-correct: actual benign predicted uncertain",
    ),
    (1, 3): (
        "error_on_benign",
        "Error",
        "error",
        "Non-correct: actual benign resulted in error",
    ),
}
CELL_KEYS = {pos: spec[0] for pos, spec in CELL_SPECS.items()}

# Outcome -> ((nonzero_bg, nonzero_fg), (zero_bg, zero_fg))
_OUTCOME_STYLES: dict[str, tuple[tuple[str, str], tuple[str, str]]] = {
    "correct": (("#133622", "#7ee787"), ("#122119", "#8b98a9")),
    "incorrect": (("#3d171a", "#ffa198"), ("#231719", "#8b98a9")),
    "uncertain": (("#3a2b0a", "#f2cc60"), ("#221d12", "#8b98a9")),
    "error": (("#3d171a", "#ffa198"), ("#231719", "#8b98a9")),
}

_HEADER_HEIGHT = 44
_ROW_HEIGHT = 52


class ConfusionWidget(QWidget):
    def __init__(self) -> None:
        super().__init__()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(plain_label("CONFUSION MATRIX", "sectionTitle"))
        self.axis_label = plain_label(
            "Rows: Actual label (ground truth)  |  Columns: Predicted verdict",
            "muted",
            wrap=True,
        )
        layout.addWidget(self.axis_label)

        self.table = QTableWidget(len(ROWS), len(COLUMNS))
        self.table.setObjectName("confusionMatrix")
        self.table.setHorizontalHeaderLabels(list(COLUMNS))
        self.table.setVerticalHeaderLabels(list(ROWS))
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        self.table.setCornerButtonEnabled(False)
        self.table.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.table.setWordWrap(True)
        self.table.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.table.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)

        h_header = self.table.horizontalHeader()
        h_header.setDefaultAlignment(Qt.AlignmentFlag.AlignCenter)
        h_header.setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        h_header.setMinimumSectionSize(74)
        h_header.setFixedHeight(_HEADER_HEIGHT)
        h_header.setHighlightSections(False)

        v_header = self.table.verticalHeader()
        v_header.setDefaultAlignment(
            Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft
        )
        v_header.setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        v_header.setDefaultSectionSize(_ROW_HEIGHT)
        v_header.setMinimumWidth(82)
        v_header.setHighlightSections(False)

        self.table.setFixedHeight(_HEADER_HEIGHT + len(ROWS) * _ROW_HEIGHT + 6)
        layout.addWidget(self.table)
        self.note = plain_label(
            "Correct: TP, TN (OK) · Incorrect: FP, FN (Wrong) · Non-correct: Uncertain, Error",
            "muted",
            wrap=True,
        )
        layout.addWidget(self.note)
        self.clear()

    def _set_cell(self, row: int, col: int, count: int | None) -> None:
        _key, short_label, outcome, description = CELL_SPECS[(row, col)]
        if count is None:
            item = QTableWidgetItem("-")
            item.setData(Qt.ItemDataRole.UserRole, None)
            bg, fg = "#161b22", "#8b98a9"
            tooltip = description
        else:
            count_int = int(count)
            item = QTableWidgetItem(f"{count_int}\n{short_label}")
            item.setData(Qt.ItemDataRole.UserRole, count_int)
            bg, fg = _OUTCOME_STYLES[outcome][0 if count_int > 0 else 1]
            tooltip = f"{description}: {count_int}"
        item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
        item.setFlags(Qt.ItemFlag.ItemIsEnabled)
        item.setBackground(QBrush(QColor(bg)))
        item.setForeground(QBrush(QColor(fg)))
        item.setToolTip(tooltip)
        self.table.setItem(row, col, item)

    def clear(self) -> None:
        for row, col in CELL_SPECS:
            self._set_cell(row, col, None)

    def set_report(self, report: Mapping[str, Any]) -> None:
        cm = report["confusion_matrix"]
        for (row, col), key in CELL_KEYS.items():
            self._set_cell(row, col, int(cm[key]))

    def cell_text(self, row: int, col: int) -> str:
        item = self.table.item(row, col)
        return item.text() if item else ""

    def cell_count(self, row: int, col: int) -> int | None:
        item = self.table.item(row, col)
        return item.data(Qt.ItemDataRole.UserRole) if item else None
