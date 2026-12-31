"""Searchable / filterable per-case results table."""

from __future__ import annotations

from typing import Any

from PyQt6.QtCore import (
    QAbstractTableModel,
    QModelIndex,
    QSortFilterProxyModel,
    Qt,
    pyqtSignal,
)
from PyQt6.QtGui import QColor, QPalette, QResizeEvent
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QComboBox,
    QHBoxLayout,
    QHeaderView,
    QLineEdit,
    QStyle,
    QStyledItemDelegate,
    QStyleOptionViewItem,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from ..models import CaseFilter, CaseRow, row_matches
from ..presentation import safe_line
from .theme import BAD, GOOD, MUTED, WARN, plain_label

COLUMNS = (
    "Case ID",
    "Split",
    "Category",
    "Ground truth",
    "Predicted",
    "Outcome",
    "Status",
    "Latency (ms)",
)
_OUTCOME_COLORS = {"correct": GOOD, "incorrect": BAD, "uncertain": WARN, "error": BAD}

# (min_width, stretch_weight, max_width) per column.
# Latency (column 7) has weight 0 so it never consumes remaining horizontal space.
_COLUMN_SPECS: tuple[tuple[int, float, int], ...] = (
    (84, 1.0, 150),   # Case ID
    (74, 0.8, 120),   # Split
    (150, 2.8, 420),  # Category
    (102, 1.2, 170),  # Ground truth
    (96, 1.2, 170),   # Predicted
    (88, 1.1, 150),   # Outcome
    (80, 1.0, 140),   # Status
    (94, 0.0, 115),   # Latency (ms)
)


class _RowContrastDelegate(QStyledItemDelegate):
    """Guarantee high-contrast text on selected rows, including colored Outcome cells."""

    def initStyleOption(self, option: QStyleOptionViewItem, index: QModelIndex) -> None:  # noqa: N802
        super().initStyleOption(option, index)
        if option.state & QStyle.StateFlag.State_Selected:
            fg = QColor("#ffffff" if option.state & QStyle.StateFlag.State_Active else "#f0f6fc")
            for group in (
                QPalette.ColorGroup.Active,
                QPalette.ColorGroup.Inactive,
                QPalette.ColorGroup.Disabled,
            ):
                option.palette.setColor(group, QPalette.ColorRole.HighlightedText, fg)
                option.palette.setColor(group, QPalette.ColorRole.Text, fg)


class CasesTableModel(QAbstractTableModel):
    def __init__(self) -> None:
        super().__init__()
        self._rows: list[CaseRow] = []

    def set_rows(self, rows: list[CaseRow]) -> None:
        self.beginResetModel()
        self._rows = list(rows)
        self.endResetModel()

    def row_at(self, source_row: int) -> CaseRow:
        return self._rows[source_row]

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self._rows)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(COLUMNS)

    def headerData(self, section: int, orientation: Qt.Orientation, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return COLUMNS[section]
        return None

    def _value(self, row: CaseRow, col: int) -> Any:
        return (
            row.case_id,
            row.split,
            row.category,
            row.ground_truth_label,
            row.predicted_verdict,
            row.outcome,
            row.status,
            row.latency_ms,
        )[col]

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if not index.isValid():
            return None
        row = self._rows[index.row()]
        value = self._value(row, index.column())
        if role == Qt.ItemDataRole.DisplayRole:
            return f"{value:.3f}" if index.column() == 7 else safe_line(value)
        if role == Qt.ItemDataRole.UserRole:  # sort key
            return value
        if role == Qt.ItemDataRole.ForegroundRole and index.column() == 5:
            return QColor(_OUTCOME_COLORS.get(row.outcome, MUTED))
        if role == Qt.ItemDataRole.TextAlignmentRole and index.column() == 7:
            return (Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter).value
        return None


class CasesFilterProxy(QSortFilterProxyModel):
    def __init__(self) -> None:
        super().__init__()
        self._filter = CaseFilter()
        self.setSortRole(Qt.ItemDataRole.UserRole)

    def set_case_filter(self, flt: CaseFilter) -> None:
        self._filter = flt
        self.invalidateFilter()

    def filterAcceptsRow(self, source_row: int, source_parent: QModelIndex) -> bool:
        model = self.sourceModel()
        return row_matches(model.row_at(source_row), self._filter)  # type: ignore[attr-defined]


class CasesPanel(QWidget):
    case_selected = pyqtSignal(str)  # case_id, or "" when nothing is selected

    def __init__(self) -> None:
        super().__init__()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(plain_label("CASE RESULTS", "sectionTitle"))

        self.search = QLineEdit()
        self.search.setPlaceholderText("Search case ID, category, verdict, explanation...")
        self.search.setClearButtonEnabled(True)
        self.verdict_box = self._combo("All verdicts")
        self.category_box = self._combo("All categories")
        self.outcome_box = self._combo("All outcomes")
        self.status_box = self._combo("All statuses")

        bar = QHBoxLayout()
        bar.addWidget(self.search, 3)
        for box in (self.verdict_box, self.category_box, self.outcome_box, self.status_box):
            bar.addWidget(box, 1)
        layout.addLayout(bar)

        self.model = CasesTableModel()
        self.proxy = CasesFilterProxy()
        self.proxy.setSourceModel(self.model)
        self.view = QTableView()
        self.view.setModel(self.proxy)
        self.view.setSortingEnabled(True)
        self.view.setAlternatingRowColors(True)
        self.view.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.view.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.view.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.view.verticalHeader().setVisible(False)
        self.view.setItemDelegate(_RowContrastDelegate(self.view))
        header = self.view.horizontalHeader()
        header.setStretchLastSection(False)
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setMinimumSectionSize(68)
        self.view.setMinimumHeight(140)
        layout.addWidget(self.view, 1)
        self.count_label = plain_label("No run yet.", "muted")
        layout.addWidget(self.count_label)

        self._applying_widths = False
        self._user_resized = False
        header.sectionResized.connect(self._on_section_resized)

        self.search.textChanged.connect(self._apply_filter)
        for box in (self.verdict_box, self.category_box, self.outcome_box, self.status_box):
            box.currentIndexChanged.connect(self._apply_filter)
        self.view.selectionModel().selectionChanged.connect(self._emit_selection)
        self._distribute_columns()

    @staticmethod
    def _combo(any_label: str) -> QComboBox:
        box = QComboBox()
        box.addItem(any_label, "")
        box.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        box.setMinimumContentsLength(8)
        return box

    def _fill(self, box: QComboBox, values: list[str]) -> None:
        box.blockSignals(True)
        while box.count() > 1:
            box.removeItem(1)
        for value in sorted(set(values)):
            box.addItem(safe_line(value), value)
        box.setCurrentIndex(0)
        box.blockSignals(False)

    def _on_section_resized(self, _logical_index: int, _old: int, _new: int) -> None:
        if not self._applying_widths and QApplication.mouseButtons() != Qt.MouseButton.NoButton:
            self._user_resized = True

    def _distribute_columns(self) -> None:
        header = self.view.horizontalHeader()
        has_rows = self.model.rowCount() > 0
        widths: list[int] = []
        for col, (min_w, _weight, max_w) in enumerate(_COLUMN_SPECS):
            base = max(min_w, header.sectionSizeHint(col) + 16)
            if has_rows:
                base = max(base, self.view.sizeHintForColumn(col) + 18)
            widths.append(min(base, max_w))

        avail = self.view.viewport().width()
        remaining = avail - sum(widths)
        while remaining > 0:
            eligible = [
                i
                for i, (_min_w, weight, max_w) in enumerate(_COLUMN_SPECS)
                if weight > 0 and widths[i] < max_w
            ]
            if not eligible:
                # Never give leftover horizontal space to the Latency column.
                widths[2] += remaining
                break
            total_weight = sum(_COLUMN_SPECS[i][1] for i in eligible)
            distributed = 0
            for i in eligible:
                _min_w, weight, max_w = _COLUMN_SPECS[i]
                share = max(1, int(remaining * (weight / total_weight)))
                add = min(share, max_w - widths[i], remaining - distributed)
                widths[i] += add
                distributed += add
                if distributed >= remaining:
                    break
            if distributed == 0:
                break
            remaining -= distributed

        self._applying_widths = True
        try:
            for col, width in enumerate(widths):
                self.view.setColumnWidth(col, width)
        finally:
            self._applying_widths = False

    def resizeEvent(self, event: QResizeEvent) -> None:  # noqa: N802 (Qt API)
        super().resizeEvent(event)
        if not self._user_resized:
            self._distribute_columns()

    def set_rows(self, rows: list[CaseRow]) -> None:
        self.search.blockSignals(True)
        self.search.clear()
        self.search.blockSignals(False)
        self._fill(self.verdict_box, [r.predicted_verdict for r in rows])
        self._fill(self.category_box, [r.category for r in rows])
        self._fill(self.outcome_box, [r.outcome for r in rows])
        self._fill(self.status_box, [r.status for r in rows])
        self.model.set_rows(rows)
        self._apply_filter()
        if not self._user_resized:
            self._distribute_columns()

    def clear(self) -> None:
        self.set_rows([])
        self.count_label.setText("No run yet.")

    def current_filter(self) -> CaseFilter:
        return CaseFilter(
            text=self.search.text(),
            verdict=self.verdict_box.currentData() or "",
            category=self.category_box.currentData() or "",
            outcome=self.outcome_box.currentData() or "",
            status=self.status_box.currentData() or "",
        )

    def _apply_filter(self) -> None:
        self.proxy.set_case_filter(self.current_filter())
        total = self.model.rowCount()
        if total:
            self.count_label.setText(f"Showing {self.proxy.rowCount()} of {total} cases")

    def visible_case_ids(self) -> list[str]:
        return [
            self.model.row_at(self.proxy.mapToSource(self.proxy.index(i, 0)).row()).case_id
            for i in range(self.proxy.rowCount())
        ]

    def select_case(self, case_id: str) -> bool:
        for i in range(self.proxy.rowCount()):
            src = self.proxy.mapToSource(self.proxy.index(i, 0)).row()
            if self.model.row_at(src).case_id == case_id:
                self.view.selectRow(i)
                return True
        return False

    def _emit_selection(self) -> None:
        rows = self.view.selectionModel().selectedRows()
        if not rows:
            self.case_selected.emit("")
            return
        src = self.proxy.mapToSource(rows[0]).row()
        self.case_selected.emit(self.model.row_at(src).case_id)
