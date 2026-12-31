"""Entry point: ``python -m benchmarks.dashboard`` (run from the repository root)."""

from __future__ import annotations

import sys


def _run() -> int:
    try:
        from .app import main
    except ModuleNotFoundError as exc:
        if (exc.name or "").startswith("PyQt6"):
            print(
                "PyQt6 is required for the benchmark dashboard but is not installed.\n"
                "The command-line benchmark (python -m benchmarks.triage_benchmark) "
                "works without it.",
                file=sys.stderr,
            )
            return 3
        raise
    return main()


if __name__ == "__main__":
    raise SystemExit(_run())
