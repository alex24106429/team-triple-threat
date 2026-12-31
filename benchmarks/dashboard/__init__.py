"""Standalone Kestrel Benchmark Dashboard (GitHub issue #25).

This package is intentionally separate from the production Kestrel GUI and the
Sigma detection engine.  Only the modules under ``ui/`` and ``app.py`` need
PyQt6; ``service``, ``registry``, ``export``, ``models`` and ``presentation``
are Qt-free and reuse :mod:`benchmarks.triage_benchmark` unchanged.

Importing this package never imports PyQt6.
"""
