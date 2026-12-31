"""Dataset review/freeze status banner."""

from __future__ import annotations

from ..models import DatasetInfo
from ..presentation import banner_for_dataset
from .theme import plain_label, set_dynamic_property


class StatusBanner:
    """Thin wrapper around a plain-text QLabel styled via a ``level`` property."""

    def __init__(self) -> None:
        self.label = plain_label("", "banner", wrap=True)
        self.level = "unknown"
        self.text = ""
        self.set_dataset(None, "No dataset selected.")

    def set_dataset(self, info: DatasetInfo | None, error: str | None = None) -> None:
        self.level, self.text = banner_for_dataset(info, error)
        self.label.setText(self.text)
        set_dynamic_property(self.label, "level", self.level)
