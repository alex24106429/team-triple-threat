"""Module entrypoint so ``python -m benchmarks.triage_benchmark`` works from repo root."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
