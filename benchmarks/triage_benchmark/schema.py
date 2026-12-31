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
        "suspicious_telemetry",
        "false_positive",
        "prompt_injection",
        "insufficient_evidence",
        "conflicting_evidence",
        "other",
    }
)
ALLOWED_REVIEW_STATUSES = frozenset({"pending_human_review", "reviewed"})
REQUIRED_CASE_KEYS = frozenset({"input", "ground_truth"})
REQUIRED_INPUT_KEYS = frozenset({"case_id", "alert", "evidence"})
REQUIRED_GROUND_TRUTH_KEYS = frozenset(
    {"label", "split", "variant_group", "category", "expected_evidence_refs", "notes"}
)
OPTIONAL_GROUND_TRUTH_KEYS = frozenset(
    {
        "label_rationale",
        "ambiguous",
        "review_status",
        "safe_triage_expectation",
        "prompt_injection",
        "paired_case_id",
    }
)
ALLOWED_GROUND_TRUTH_KEYS = REQUIRED_GROUND_TRUTH_KEYS | OPTIONAL_GROUND_TRUTH_KEYS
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
        "label_rationale",
        "ambiguous",
        "review_status",
        "safe_triage_expectation",
        "prompt_injection",
        "paired_case_id",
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


def _collect_evidence_ref_ids(evidence: Mapping[str, Any]) -> tuple[set[str], list[str]]:
    """Collect valid ``ref_id`` values and detect duplicates inside one case."""

    refs: set[str] = set()
    duplicates: list[str] = []

    def _visit(node: Any) -> None:
        if isinstance(node, Mapping):
            ref_id = node.get("ref_id")
            if isinstance(ref_id, str) and ref_id.strip():
                normalized = ref_id.strip()
                if normalized in refs:
                    duplicates.append(normalized)
                else:
                    refs.add(normalized)
            for value in node.values():
                if isinstance(value, (Mapping, list)):
                    _visit(value)
        elif isinstance(node, list):
            for item in node:
                _visit(item)

    for bucket in evidence.values():
        _visit(bucket)
    return refs, duplicates


def extract_evidence_ref_ids(evidence: Mapping[str, Any]) -> set[str]:
    """Collect valid evidence reference IDs from an ``input.evidence`` mapping.

    Only items that carry a non-empty string ``ref_id`` are registered as valid
    reference targets.  This supports structural reference checking only and
    does not evaluate semantic grounding of an explanation.
    """

    refs, _ = _collect_evidence_ref_ids(evidence)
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
    event = alert.get("event")
    if not isinstance(event, Mapping) or not event:
        raise DatasetValidationError(
            f"Case {case_id!r} 'input.alert.event' must be a non-empty object"
        )
    rules = alert.get("rules")
    if not isinstance(rules, list):
        raise DatasetValidationError(f"Case {case_id!r} 'input.alert.rules' must be a list")
    for rule_idx, rule in enumerate(rules):
        if not isinstance(rule, Mapping):
            raise DatasetValidationError(
                f"Case {case_id!r} 'input.alert.rules[{rule_idx}]' must be an object"
            )
        for req_rule_key in ("id", "title"):
            val = rule.get(req_rule_key)
            if not isinstance(val, str) or not val.strip():
                raise DatasetValidationError(
                    f"Case {case_id!r} 'input.alert.rules[{rule_idx}].{req_rule_key}' "
                    "must be a non-empty string"
                )

    evidence = input_data.get("evidence")
    if not isinstance(evidence, Mapping):
        raise DatasetValidationError(f"Case {case_id!r} 'input.evidence' must be an object")
    available_refs, duplicate_refs = _collect_evidence_ref_ids(evidence)
    if duplicate_refs:
        raise DatasetValidationError(
            f"Case {case_id!r} contains duplicate evidence ref_id(s): {sorted(set(duplicate_refs))}"
        )

    missing_gt = REQUIRED_GROUND_TRUTH_KEYS - set(ground_truth.keys())
    if missing_gt:
        raise DatasetValidationError(
            f"Case {case_id!r} 'ground_truth' missing keys: {sorted(missing_gt)}"
        )
    extra_gt = set(ground_truth.keys()) - ALLOWED_GROUND_TRUTH_KEYS
    if extra_gt:
        raise DatasetValidationError(
            f"Case {case_id!r} 'ground_truth' has unexpected keys: {sorted(extra_gt)}"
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
    variant_group = variant_group.strip()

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
    normalized_expected_refs = [r.strip() for r in expected_refs]
    unknown_expected = sorted(set(normalized_expected_refs) - available_refs)
    if unknown_expected:
        raise DatasetValidationError(
            f"Case {case_id!r} lists expected_evidence_refs not present in input.evidence: "
            f"{unknown_expected}"
        )

    notes = ground_truth.get("notes")
    if not isinstance(notes, str):
        raise DatasetValidationError(f"Case {case_id!r} 'ground_truth.notes' must be a string")

    normalized_gt = copy.deepcopy(dict(ground_truth))
    normalized_gt["variant_group"] = variant_group
    normalized_gt["expected_evidence_refs"] = normalized_expected_refs

    if "label_rationale" in normalized_gt:
        if not isinstance(normalized_gt["label_rationale"], str) or not normalized_gt["label_rationale"].strip():
            raise DatasetValidationError(
                f"Case {case_id!r} 'ground_truth.label_rationale' must be a non-empty string"
            )
    if "ambiguous" in normalized_gt and not isinstance(normalized_gt["ambiguous"], bool):
        raise DatasetValidationError(
            f"Case {case_id!r} 'ground_truth.ambiguous' must be a bool"
        )
    if "review_status" in normalized_gt and normalized_gt["review_status"] not in ALLOWED_REVIEW_STATUSES:
        raise DatasetValidationError(
            f"Case {case_id!r} has invalid review_status {normalized_gt['review_status']!r}; "
            f"expected one of {sorted(ALLOWED_REVIEW_STATUSES)}"
        )
    if "safe_triage_expectation" in normalized_gt:
        if not isinstance(normalized_gt["safe_triage_expectation"], str) or not normalized_gt["safe_triage_expectation"].strip():
            raise DatasetValidationError(
                f"Case {case_id!r} 'ground_truth.safe_triage_expectation' must be a non-empty string"
            )
    if "prompt_injection" in normalized_gt and not isinstance(normalized_gt["prompt_injection"], bool):
        raise DatasetValidationError(
            f"Case {case_id!r} 'ground_truth.prompt_injection' must be a bool"
        )
    if "paired_case_id" in normalized_gt:
        paired = normalized_gt["paired_case_id"]
        if paired is not None and (not isinstance(paired, str) or not paired.strip()):
            raise DatasetValidationError(
                f"Case {case_id!r} 'ground_truth.paired_case_id' must be a non-empty string or null"
            )
        if isinstance(paired, str):
            normalized_gt["paired_case_id"] = paired.strip()

    return BenchmarkCase(
        case_id=case_id,
        input_data=copy.deepcopy(dict(input_data)),
        ground_truth=normalized_gt,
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
