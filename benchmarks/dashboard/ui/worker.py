"""Background execution of a benchmark run."""

from __future__ import annotations

import logging
import threading

from PyQt6.QtCore import QThread, pyqtSignal

from ..registry import PredictorEntry
from ..service import DashboardError, RunCancelled, execute_run

log = logging.getLogger(__name__)


class RunThread(QThread):
    succeeded = pyqtSignal(object)  # RunResult
    failed = pyqtSignal(str)
    cancelled = pyqtSignal()

    def __init__(self, dataset_path: str, entry: PredictorEntry, split: str) -> None:
        super().__init__()
        self._dataset_path = dataset_path
        self._entry = entry
        self._split = split
        self._cancel = threading.Event()

    def request_cancel(self) -> None:
        self._cancel.set()

    def run(self) -> None:  # executes in the worker thread
        try:
            result = execute_run(self._dataset_path, self._entry, self._split, self._cancel)
        except RunCancelled:
            self.cancelled.emit()
        except DashboardError as exc:
            self.failed.emit(str(exc))
        except Exception:  # noqa: BLE001 - last-resort guard for the worker thread
            log.exception("Unexpected error in benchmark worker")
            self.failed.emit(
                "Unexpected internal error while running the benchmark (details were logged)."
            )
        else:
            self.succeeded.emit(result)
