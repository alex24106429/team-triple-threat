"""KPI cards for the headline metrics."""

from __future__ import annotations

from typing import Any, Mapping

from PyQt6.QtWidgets import QFrame, QGridLayout, QVBoxLayout, QWidget

from ..presentation import fmt_latency, fmt_metric, fmt_percentage
from .theme import plain_label

_KPI_METRICS = (
    ("accuracy", "ACCURACY"),
    ("precision", "PRECISION"),
    ("recall", "RECALL"),
    ("coverage", "COVERAGE"),
    ("false_positive_rate", "FALSE POSITIVE RATE (FPR)"),
    ("false_negative_rate", "FALSE NEGATIVE RATE (FNR)"),
)
PLACEHOLDER = "-"


class KpiCard(QFrame):
    def __init__(self, title: str) -> None:
        super().__init__()
        self.setObjectName("card")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(8, 6, 8, 6)
        layout.setSpacing(2)
        self.title = plain_label(title, "cardTitle", wrap=True)
        self.value = plain_label(PLACEHOLDER, "cardValue")
        layout.addWidget(self.title)
        layout.addWidget(self.value)

    def set_value(self, text: str, tooltip: str = "") -> None:
        self.value.setText(text)
        self.setToolTip(tooltip)


class MetricsPanel(QWidget):
    """Shows values taken verbatim from the evaluator report (nothing recomputed)."""

    def __init__(self) -> None:
        super().__init__()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(plain_label("KEY METRICS", "sectionTitle"))
        grid = QGridLayout()
        grid.setSpacing(8)
        self.cards: dict[str, KpiCard] = {}
        keys = [(k, t) for k, t in _KPI_METRICS] + [
            ("latency_median", "LATENCY (MEDIAN)"),
            ("latency_max", "LATENCY (MAX)"),
        ]
        for idx, (key, title) in enumerate(keys):
            card = KpiCard(title)
            self.cards[key] = card
            grid.addWidget(card, idx // 2, idx % 2)
        layout.addLayout(grid)
        self.extra = plain_label("No run yet.", "muted", wrap=True)
        layout.addWidget(self.extra)
        self.clear()

    def clear(self) -> None:
        for card in self.cards.values():
            card.set_value(PLACEHOLDER)
        self.extra.setText("No run yet.")

    def set_report(self, report: Mapping[str, Any]) -> None:
        defs = report.get("metric_definitions", {})
        metrics = report["metrics"]
        for key, _title in _KPI_METRICS:
            raw = metrics.get(key)
            definition = str(defs.get(key, "")).strip()
            detail = (
                "Undefined (denominator is 0)"
                if raw is None
                else f"Raw ratio: {fmt_metric(raw)}"
            )
            tooltip = f"{definition}\n{detail}" if definition else detail
            self.cards[key].set_value(fmt_percentage(raw), tooltip)
        lat = report["latency_ms"]
        note = "Measured in this run around predictor.predict(); may differ between runs."
        self.cards["latency_median"].set_value(fmt_latency(lat.get("median")), note)
        self.cards["latency_max"].set_value(fmt_latency(lat.get("max")), note)
        counts = report["counts"]
        self.extra.setText(
            f"Cases: {counts['total_cases']} total | {counts['binary_verdicts']} binary | "
            f"{counts['uncertain']} uncertain | {counts['error']} error"
        )
