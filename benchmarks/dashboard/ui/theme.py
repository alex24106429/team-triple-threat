"""Dark cybersecurity theme (single fixed theme, no switch) and small helpers."""

from __future__ import annotations

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QLabel, QWidget

BG = "#0d1117"
PANEL = "#161b22"
PANEL_ALT = "#1c232d"
BORDER = "#2d3846"
TEXT = "#d5dde8"
MUTED = "#8b98a9"
ACCENT = "#2f81f7"
GOOD = "#3fb950"
BAD = "#f85149"
WARN = "#d29922"

STYLESHEET = f"""
QWidget {{ background-color: {BG}; color: {TEXT}; font-size: 10pt; }}
QScrollArea {{ background-color: {BG}; border: none; }}
QLabel {{ background: transparent; }}
QLabel#title {{ font-size: 15pt; font-weight: 600; letter-spacing: 1px; }}
QLabel#subtitle, QLabel#muted {{ color: {MUTED}; }}
QLabel#sectionTitle {{ color: {MUTED}; font-size: 8.5pt; font-weight: 600; letter-spacing: 1px; }}
QLabel#banner {{ padding: 8px 10px; border-radius: 4px; font-weight: 600;
    border: 1px solid {BORDER}; background-color: {PANEL}; }}
QLabel#banner[level="draft"] {{ background-color: #3a2a05; color: #ffd27a; border-color: {WARN}; }}
QLabel#banner[level="unknown"] {{ background-color: #3d1517; color: #ffb3ae; border-color: {BAD}; }}
QLabel#banner[level="info"] {{ background-color: #10253f; color: #a5cdff; border-color: {ACCENT}; }}
QLabel#staleBanner {{ padding: 8px 10px; border-radius: 4px; font-weight: 600;
    background-color: #3d1517; color: #ffb3ae; border: 1px solid {BAD}; }}
QLabel#runContext {{ padding: 4px 2px; color: {MUTED}; }}
QFrame#card {{ background-color: {PANEL}; border: 1px solid {BORDER}; border-radius: 6px; }}
QFrame#card QLabel#cardValue {{ font-size: 15pt; font-weight: 600; }}
QFrame#card QLabel#cardTitle {{ color: {MUTED}; font-size: 8.5pt; }}
QWidget[stale="true"] QFrame#card, QWidget[stale="true"] QTableView,
QWidget[stale="true"] QTableWidget, QWidget[stale="true"] QPlainTextEdit {{
    border-color: {BAD}; }}
QWidget[stale="true"] QLabel#cardValue {{ color: {MUTED}; text-decoration: line-through; }}
QPushButton {{ background-color: {PANEL_ALT}; border: 1px solid {BORDER}; border-radius: 4px;
    padding: 5px 12px; }}
QPushButton:hover {{ border-color: {ACCENT}; }}
QPushButton:disabled {{ color: #566170; border-color: {PANEL}; }}
QPushButton#primary {{ background-color: {ACCENT}; border-color: {ACCENT}; color: white;
    font-weight: 600; }}
QPushButton#primary:disabled {{ background-color: #1d3552; color: #7b8da3; }}
QComboBox, QLineEdit, QPlainTextEdit {{ background-color: {PANEL}; border: 1px solid {BORDER};
    border-radius: 4px; padding: 3px 6px; selection-background-color: {ACCENT}; }}
QComboBox QAbstractItemView {{ background-color: {PANEL}; selection-background-color: {ACCENT}; }}
QPlainTextEdit {{ font-family: Consolas, "Courier New", monospace; font-size: 9.5pt; }}
QTableView, QTableWidget {{ background-color: {PANEL}; alternate-background-color: {PANEL_ALT};
    gridline-color: {BORDER}; border: 1px solid {BORDER};
    selection-background-color: #1d4e89; selection-color: #ffffff; }}
QTableView::item {{ padding: 2px 6px; }}
QTableView::item:selected {{ background-color: #1d4e89; color: #ffffff; }}
QTableView::item:selected:!active {{ background-color: #1b3d68; color: #f0f6fc; }}
QTableCornerButton::section, QTableCornerButton::section:disabled {{
    background-color: {PANEL_ALT};
    border: none;
    border-right: 1px solid {BORDER};
    border-bottom: 1px solid {BORDER};
}}
QHeaderView::section {{ background-color: {PANEL_ALT}; color: {MUTED}; border: none;
    border-right: 1px solid {BORDER}; border-bottom: 1px solid {BORDER}; padding: 4px 6px; }}
QTableWidget#confusionMatrix QHeaderView::section {{
    font-size: 9pt; font-weight: 600; padding: 3px 4px;
}}
QTableWidget#confusionMatrix QHeaderView::section:horizontal {{ color: #a5cdff; }}
QTableWidget#confusionMatrix QHeaderView::section:vertical {{ color: {TEXT}; padding-left: 6px; }}
QTabWidget::pane {{ border: 1px solid {BORDER}; }}
QTabBar::tab {{ background: {PANEL}; padding: 5px 12px; border: 1px solid {BORDER}; }}
QTabBar::tab:selected {{ background: {PANEL_ALT}; border-bottom-color: {ACCENT}; }}
QSplitter::handle {{ background-color: {BORDER}; }}
QStatusBar {{ background-color: {PANEL}; color: {MUTED}; }}
QToolTip {{ background-color: {PANEL_ALT}; color: {TEXT}; border: 1px solid {BORDER}; }}
"""


def plain_label(text: str = "", object_name: str = "", *, wrap: bool = False) -> QLabel:
    """QLabel that never interprets its text as rich text."""

    label = QLabel(text)
    label.setTextFormat(Qt.TextFormat.PlainText)
    if object_name:
        label.setObjectName(object_name)
    label.setWordWrap(wrap)
    return label


def set_dynamic_property(widget: QWidget, name: str, value: object) -> None:
    """Set a QSS-selectable property and re-polish the widget tree."""

    widget.setProperty(name, value)
    for w in [widget, *widget.findChildren(QWidget)]:
        style = w.style()
        style.unpolish(w)
        style.polish(w)
