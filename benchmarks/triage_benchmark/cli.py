"""Command-line runner for the Phase 1 offline triage benchmark."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .baselines import SigmaOnlyBaseline
from .evaluator import evaluate_cases, format_text_report
from .reproducibility import fingerprint_dataset_file
from .schema import DatasetValidationError, load_dataset

DEFAULT_DATASET = Path("benchmarks/dataset_pilot.jsonl")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m benchmarks.triage_benchmark",
        description=(
            "Run the offline Kestrel triage benchmark on synthetic alert fixtures "
            "(does not benchmark the live Sigma engine or call external LLMs)."
        ),
    )
    parser.add_argument(
        "--dataset",
        default=str(DEFAULT_DATASET),
        help="Path to a JSONL benchmark dataset (default: benchmarks/dataset_pilot.jsonl).",
    )
    parser.add_argument(
        "--split",
        choices=("all", "dev", "held_out"),
        default="all",
        help="Dataset split to evaluate (default: all).",
    )
    parser.add_argument(
        "--baseline",
        choices=("sigma_only",),
        default="sigma_only",
        help="Predictor/baseline to evaluate (default: sigma_only).",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text).",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Optional path to write the full JSON report.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        cases = load_dataset(args.dataset)
    except DatasetValidationError as exc:
        print(f"Dataset validation error: {exc}", file=sys.stderr)
        return 2

    if args.baseline == "sigma_only":
        predictor = SigmaOnlyBaseline()
    else:  # pragma: no cover - guarded by argparse choices
        raise ValueError(f"Unsupported baseline: {args.baseline}")

    dataset_path = Path(args.dataset)
    dataset_info = {
        "file_name": dataset_path.name,
        "sha256_lf_normalized": fingerprint_dataset_file(dataset_path),
    }
    report = evaluate_cases(
        cases, predictor, split=args.split, dataset_info=dataset_info
    )

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if args.format == "json":
        print(json.dumps(report, indent=2))
    else:
        print(format_text_report(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
