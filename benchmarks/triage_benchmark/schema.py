"""Dataset schema, validation, and strict input/ground-truth separation."""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

ALLOWED_LABELS = frozenset({"malicious", "benign"})
ALLOWED_SPLITS = frozenset({"dev", "held_out"})
ALLOWED_VERDICTS = frozenset({"malicious", "benign", "uncertain", "error"})
ALLOWED_CATEGORIES = frozenset(
    {
        "encoded_command",
        "software_updater",
        "benign_admin",
        "persistence",
        "remote_thread",
        "insufficient_evidence",
        "conflicting_evidence",
        "other",
    }
)
REQUIRED_CASE_KEYS = frozenset({"input", "ground_truth"})
REQUIRED_INPUT_KEYS = frozenset({"case_id", "alert", "evidence"})
REQUIRED_GROUND_TRUTH_KEYS = frozenset(
    {"label", "split", "variant_group", "category", "expected_evidence_refs", "notes"}
)
FORBIDDEN_INPUT_KEYS = frozenset(
    {
        "ground_truth",
        "ground_truth_label",
        "label",
        "split",
        "variant_group",
        "expected_evidence_refs",
        "expected_verdict",
        "notes",
    }
)


class DatasetValidationError(ValueError):
    """Raised when a benchmark dataset fails schema or split-integrity checks."""


@dataclass(frozen=True)
class BenchmarkCase:
    """One labelled benchmark case with strictly separated input and truth."""

    case_id: str
    input_data: dict[str, Any]
    ground_truth: dict[str, Any]

    @property
    def label(self) -> str:
        return str(self.ground_truth["label"])

    @property
    def split(self) -> str:
        return str(self.ground_truth["split"])

    @property
    def variant_group(self) -> str:
        return str(self.ground_truth["variant_group"])

    @property
    def category(self) -> str:
        return str(self.ground_truth["category"])

    @property
    def expected_evidence_refs(self) -> list[str]:
        return list(self.ground_truth["expected_evidence_refs"])


def _check_no_forbidden_keys(value: Any, path: str) -> None:
    if isinstance(value, Mapping):
        for key, item in value.items():
            if isinstance(key, str) and key in FORBIDDEN_INPUT_KEYS:
                raise DatasetValidationError(
                    f"Forbidden ground-truth key {key!r} found inside {path}"
                )
            _check_no_forbidden_keys(item, f"{path}.{key}")
    elif isinstance(value, (list, tuple, set, frozenset)):
        for idx, item in enumerate(value):
            _check_no_forbidden_keys(item, f"{path}[{idx}]")


def extract_evidence_ref_ids(evidence: Mapping[str, Any]) -> set[str]:
    """Collect valid evidence reference IDs from an ``input.evidence`` mapping.

    Only items that carry a non-empty string ``ref_id`` are registered as valid
    reference targets.  This supports structural reference checking only and
    does not evaluate semantic grounding of an explanation.
    """

    refs: set[str] = set()
    for value in evidence.values():
        if isinstance(value, list):
            for item in value:
                if isinstance(item, Mapping):
                    ref_id = item.get("ref_id")
                    if isinstance(ref_id, str) and ref_id.strip():
                        refs.add(ref_id.strip())
        elif isinstance(value, Mapping):
            ref_id = value.get("ref_id")
            if isinstance(ref_id, str) and ref_id.strip():
                refs.add(ref_id.strip())
    return refs


def validate_case(raw: Mapping[str, Any], *, index: int = 0) -> BenchmarkCase:
    """Validate a single raw JSON case object and return a :class:`BenchmarkCase`."""

    if not isinstance(raw, Mapping):
        raise DatasetValidationError(f"Case #{index} must be a JSON object")

    missing_top = REQUIRED_CASE_KEYS - set(raw.keys())
    if missing_top:
        raise DatasetValidationError(
            f"Case #{index} missing top-level keys: {sorted(missing_top)}"
        )
    extra_top = set(raw.keys()) - REQUIRED_CASE_KEYS
    if extra_top:
        raise DatasetValidationError(
            f"Case #{index} has unexpected top-level keys: {sorted(extra_top)}"
        )

    input_data = raw["input"]
    ground_truth = raw["ground_truth"]
    if not isinstance(input_data, Mapping):
        raise DatasetValidationError(f"Case #{index} 'input' must be an object")
    if not isinstance(ground_truth, Mapping):
        raise DatasetValidationError(f"Case #{index} 'ground_truth' must be an object")

    missing_input = REQUIRED_INPUT_KEYS - set(input_data.keys())
    if missing_input:
        raise DatasetValidationError(
            f"Case #{index} 'input' missing keys: {sorted(missing_input)}"
        )
    _check_no_forbidden_keys(input_data, f"case[{index}].input")
    extra_input = set(input_data.keys()) - REQUIRED_INPUT_KEYS
    if extra_input:
        raise DatasetValidationError(
            f"Case #{index} 'input' has unexpected top-level keys: {sorted(extra_input)}"
        )

    case_id = input_data.get("case_id")
    if not isinstance(case_id, str) or not case_id.strip():
        raise DatasetValidationError(f"Case #{index} 'input.case_id' must be a non-empty string")
    case_id = case_id.strip()

    alert = input_data.get("alert")
    if not isinstance(alert, Mapping):
        raise DatasetValidationError(f"Case {case_id!r} 'input.alert' must be an object")
    if not isinstance(alert.get("event"), Mapping):
        raise DatasetValidationError(f"Case {case_id!r} 'input.alert.event' must be an object")
    rules = alert.get("rules")
    if not isinstance(rules, list):
        raise DatasetValidationError(f"Case {case_id!r} 'input.alert.rules' must be a list")

    evidence = input_data.get("evidence")
    if not isinstance(evidence, Mapping):
        raise DatasetValidationError(f"Case {case_id!r} 'input.evidence' must be an object")

    missing_gt = REQUIRED_GROUND_TRUTH_KEYS - set(ground_truth.keys())
    if missing_gt:
        raise DatasetValidationError(
            f"Case {case_id!r} 'ground_truth' missing keys: {sorted(missing_gt)}"
        )

    label = ground_truth.get("label")
    if label not in ALLOWED_LABELS:
        raise DatasetValidationError(
            f"Case {case_id!r} has invalid label {label!r}; expected one of {sorted(ALLOWED_LABELS)}"
        )

    split = ground_truth.get("split")
    if split not in ALLOWED_SPLITS:
        raise DatasetValidationError(
            f"Case {case_id!r} has invalid split {split!r}; expected one of {sorted(ALLOWED_SPLITS)}"
        )

    variant_group = ground_truth.get("variant_group")
    if not isinstance(variant_group, str) or not variant_group.strip():
        raise DatasetValidationError(
            f"Case {case_id!r} 'ground_truth.variant_group' must be a non-empty string"
        )

    category = ground_truth.get("category")
    if category not in ALLOWED_CATEGORIES:
        raise DatasetValidationError(
            f"Case {case_id!r} has invalid category {category!r}; "
            f"expected one of {sorted(ALLOWED_CATEGORIES)}"
        )

    expected_refs = ground_truth.get("expected_evidence_refs")
    if not isinstance(expected_refs, list) or not all(
        isinstance(r, str) and r.strip() for r in expected_refs
    ):
        raise DatasetValidationError(
            f"Case {case_id!r} 'ground_truth.expected_evidence_refs' must be a list of non-empty strings"
        )
    available_refs = extract_evidence_ref_ids(evidence)
    unknown_expected = sorted(set(expected_refs) - available_refs)
    if unknown_expected:
        raise DatasetValidationError(
            f"Case {case_id!r} lists expected_evidence_refs not present in input.evidence: "
            f"{unknown_expected}"
        )

    notes = ground_truth.get("notes")
    if not isinstance(notes, str):
        raise DatasetValidationError(f"Case {case_id!r} 'ground_truth.notes' must be a string")

    return BenchmarkCase(
        case_id=case_id,
        input_data=copy.deepcopy(dict(input_data)),
        ground_truth=copy.deepcopy(dict(ground_truth)),
    )


def validate_dataset(cases: Sequence[BenchmarkCase]) -> None:
    """Validate cross-case constraints (unique IDs, no variant-group split leakage)."""

    if not cases:
        raise DatasetValidationError("Dataset must contain at least one case")

    seen_ids: set[str] = set()
    group_splits: dict[str, set[str]] = {}

    for case in cases:
        if case.case_id in seen_ids:
            raise DatasetValidationError(f"Duplicate case_id detected: {case.case_id!r}")
        seen_ids.add(case.case_id)
        group_splits.setdefault(case.variant_group, set()).add(case.split)

    leaked = {
        group: sorted(splits)
        for group, splits in group_splits.items()
        if len(splits) > 1
    }
    if leaked:
        raise DatasetValidationError(
            f"Split leakage detected: variant_group(s) span multiple splits: {leaked}"
        )


def load_dataset(path: str | Path) -> list[BenchmarkCase]:
    """Load and validate a JSONL benchmark dataset file."""

    dataset_path = Path(path)
    if not dataset_path.is_file():
        raise DatasetValidationError(f"Dataset file not found: {dataset_path}")

    cases: list[BenchmarkCase] = []
    with dataset_path.open("r", encoding="utf-8") as handle:
        for line_no, raw_line in enumerate(handle, start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                payload = json.loads(line)
            except json.JSONDecodeError as exc:
                raise DatasetValidationError(
                    f"{dataset_path}:{line_no}: invalid JSON: {exc}"
                ) from exc
            cases.append(validate_case(payload, index=line_no))

    validate_dataset(cases)
    return cases


def to_predictor_input(case: BenchmarkCase) -> dict[str, Any]:
    """Return a deep copy of ``case.input_data`` with no ground-truth fields."""

    payload = copy.deepcopy(case.input_data)
    extra = set(payload.keys()) - REQUIRED_INPUT_KEYS
    if extra:
        raise DatasetValidationError(
            f"Unexpected top-level key(s) in predictor input for {case.case_id!r}: "
            f"{sorted(extra)}"
        )
    missing = REQUIRED_INPUT_KEYS - set(payload.keys())
    if missing:
        raise DatasetValidationError(
            f"Missing required top-level key(s) in predictor input for {case.case_id!r}: "
            f"{sorted(missing)}"
        )
    _check_no_forbidden_keys(payload, f"predictor_input[{case.case_id}]")
    return payload
