#!/usr/bin/env python
"""Convenience launcher for the sigmatch Windows service commands."""

from __future__ import annotations

import sys

from sigmatch.windows_service import main


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
