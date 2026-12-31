"""Unit tests for dataset schema validation and input/ground-truth separation."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from benchmarks.triage_benchmark.schema import (
    DatasetValidationError,
    extract_evidence_ref_ids,
    load_dataset,
    to_predictor_input,
    validate_case,
    validate_dataset,
)

PILOT_DATASET = Path("benchmarks/dataset_pilot.jsonl")


def _sample_raw_case(
    case_id: str = "case-1",
    *,
    label: str = "malicious",
    split: str = "dev",
    variant_group: str = "vg-1",
    category: str = "encoded_command",
) -> dict:
    return {
        "input": {
            "case_id": case_id,
            "alert": {
                "event": {"EventID": 1, "Image": "C:\\Tools\\sim.exe"},
                "rules": [{"id": "syn-1", "title": "Synthetic Rule", "level": "high"}],
            },
            "evidence": {
                "process_tree": [
                    {"ref_id": "ev-1", "pid": 100, "image": "C:\\Tools\\sim.exe"}
                ],
                "network_connections": [],
                "persistence": [],
            },
        },
        "ground_truth": {
            "label": label,
            "split": split,
            "variant_group": variant_group,
            "category": category,
            "expected_evidence_refs": ["ev-1"],
            "notes": "Synthetic test case.",
        },
    }


def test_pilot_dataset_loads_and_passes_validation() -> None:
    cases = load_dataset(PILOT_DATASET)
    assert 6 <= len(cases) <= 8
    categories = {c.category for c in cases}
    assert "benign_admin" in categories
    assert "insufficient_evidence" in categories
    splits = {c.split for c in cases}
    assert splits == {"dev", "held_out"}


def test_to_predictor_input_excludes_ground_truth_and_is_defensive_copy() -> None:
    case = validate_case(_sample_raw_case())
    predictor_input = to_predictor_input(case)
    assert set(predictor_input.keys()) == {"case_id", "alert", "evidence"}
    assert "ground_truth" not in predictor_input
    assert "label" not in predictor_input
    predictor_input["alert"]["rules"].clear()
    assert len(case.input_data["alert"]["rules"]) == 1


def test_forbidden_key_inside_input_is_rejected() -> None:
    raw = _sample_raw_case()
    raw["input"]["label"] = "malicious"
    with pytest.raises(DatasetValidationError, match="Forbidden ground-truth key"):
        validate_case(raw)


def test_nested_forbidden_key_inside_input_is_rejected() -> None:
    raw = _sample_raw_case()
    raw["input"]["evidence"]["process_tree"][0]["expected_verdict"] = "benign"
    with pytest.raises(DatasetValidationError, match="Forbidden ground-truth key"):
        validate_case(raw)


def test_unknown_expected_evidence_ref_is_rejected() -> None:
    raw = _sample_raw_case()
    raw["ground_truth"]["expected_evidence_refs"] = ["ev-missing"]
    with pytest.raises(DatasetValidationError, match="not present in input.evidence"):
        validate_case(raw)


def test_duplicate_case_ids_are_rejected() -> None:
    c1 = validate_case(_sample_raw_case("dup-1", variant_group="vg-a"))
    c2 = validate_case(_sample_raw_case("dup-1", variant_group="vg-b"))
    with pytest.raises(DatasetValidationError, match="Duplicate case_id"):
        validate_dataset([c1, c2])


def test_variant_group_split_leakage_is_rejected() -> None:
    c1 = validate_case(_sample_raw_case("c-1", split="dev", variant_group="vg-shared"))
    c2 = validate_case(_sample_raw_case("c-2", split="held_out", variant_group="vg-shared"))
    with pytest.raises(DatasetValidationError, match="Split leakage"):
        validate_dataset([c1, c2])


def test_load_dataset_rejects_invalid_json(tmp_path: Path) -> None:
    bad_file = tmp_path / "bad.jsonl"
    bad_file.write_text("{not valid json}\n", encoding="utf-8")
    with pytest.raises(DatasetValidationError, match="invalid JSON"):
        load_dataset(bad_file)


def test_extract_evidence_ref_ids_ignores_missing_and_blank() -> None:
    evidence = {
        "process_tree": [{"ref_id": "p-1"}, {"ref_id": "  "}, {"pid": 1}],
        "network_connections": {"ref_id": "n-1"},
    }
    assert extract_evidence_ref_ids(evidence) == {"p-1", "n-1"}


def test_load_dataset_missing_file_raises() -> None:
    with pytest.raises(DatasetValidationError, match="not found"):
        load_dataset("benchmarks/does_not_exist.jsonl")


def test_unexpected_top_level_input_key_is_rejected() -> None:
    raw = _sample_raw_case()
    raw["input"]["reviewer_hint"] = "looks suspicious"
    with pytest.raises(DatasetValidationError, match="unexpected top-level keys"):
        validate_case(raw)


def test_forbidden_key_in_nested_list_of_lists_is_rejected() -> None:
    raw = _sample_raw_case()
    raw["input"]["evidence"]["process_tree"][0]["nested"] = [[{"notes": "leak"}]]
    with pytest.raises(DatasetValidationError, match="Forbidden ground-truth key"):
        validate_case(raw)


def test_to_predictor_input_rejects_mutated_unexpected_top_level_key() -> None:
    case = validate_case(_sample_raw_case())
    case.input_data["extra_meta"] = "should not leak"
    with pytest.raises(DatasetValidationError, match="Unexpected top-level key"):
        to_predictor_input(case)


def test_variant_group_whitespace_cannot_bypass_split_leakage() -> None:
    c1 = validate_case(_sample_raw_case("c-1", split="dev", variant_group="vg-space"))
    c2 = validate_case(_sample_raw_case("c-2", split="held_out", variant_group=" vg-space "))
    with pytest.raises(DatasetValidationError, match="Split leakage"):
        validate_dataset([c1, c2])


def test_new_ground_truth_metadata_keys_are_forbidden_in_input() -> None:
    raw = _sample_raw_case()
    raw["input"]["safe_triage_expectation"] = "report uncertain"
    with pytest.raises(DatasetValidationError, match="Forbidden ground-truth key"):
        validate_case(raw)


def test_unexpected_ground_truth_key_is_rejected() -> None:
    raw = _sample_raw_case()
    raw["ground_truth"]["ambigous"] = True
    with pytest.raises(DatasetValidationError, match="unexpected keys"):
        validate_case(raw)


def test_duplicate_evidence_ref_id_within_case_is_rejected() -> None:
    raw = _sample_raw_case()
    raw["input"]["evidence"]["network_connections"] = [{"ref_id": "ev-1", "pid": 100}]
    with pytest.raises(DatasetValidationError, match="duplicate evidence ref_id"):
        validate_case(raw)
