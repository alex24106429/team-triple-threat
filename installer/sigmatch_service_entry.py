"""PyInstaller entry point for the standalone sigmatch Windows service."""

from __future__ import annotations

import sys

from sigmatch.frozen_service import main


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
