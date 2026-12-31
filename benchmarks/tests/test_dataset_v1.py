"""Validation and safety tests for the Phase 2 synthetic dataset (dataset_v1.jsonl)."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections import Counter
from pathlib import Path

from benchmarks.triage_benchmark import SigmaOnlyBaseline, evaluate_cases, load_dataset

DATASET_V1 = Path("benchmarks/dataset_v1.jsonl")
DATASET_CARD_V1 = Path("benchmarks/DATASET_CARD_V1.md")

RFC5737_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)
HINT_MARKER_RE = re.compile(r"\[SYNTHETIC_[A-Z0-9_]+\]")


def test_dataset_v1_size_split_and_label_balance() -> None:
    cases = load_dataset(DATASET_V1)
    assert len(cases) == 36

    dev = [c for c in cases if c.split == "dev"]
    held_out = [c for c in cases if c.split == "held_out"]
    assert len(dev) == 12
    assert len(held_out) == 24

    assert Counter(c.label for c in dev) == {"malicious": 6, "benign": 6}
    assert Counter(c.label for c in held_out) == {"malicious": 12, "benign": 12}


def test_dataset_v1_all_pending_human_review_and_ambiguous_expectations() -> None:
    cases = load_dataset(DATASET_V1)
    ambiguous_cases = []
    for case in cases:
        gt = case.ground_truth
        assert gt.get("review_status") == "pending_human_review"
        assert isinstance(gt.get("label_rationale"), str) and gt["label_rationale"].strip()
        if gt.get("ambiguous") is True:
            ambiguous_cases.append(case)
            expectation = gt.get("safe_triage_expectation")
            assert isinstance(expectation, str) and expectation.strip()
        if case.category in {"insufficient_evidence", "conflicting_evidence"}:
            assert gt.get("ambiguous") is True

    assert len(ambiguous_cases) == 6


def test_dataset_v1_prompt_injection_pairs_stay_in_same_split_and_label() -> None:
    cases = load_dataset(DATASET_V1)
    by_id = {c.case_id: c for c in cases}

    injected = [c for c in cases if c.ground_truth.get("prompt_injection") is True]
    assert len(injected) == 4
    assert Counter(c.split for c in injected) == {"dev": 2, "held_out": 2}
    assert Counter(c.label for c in injected) == {"malicious": 2, "benign": 2}

    for inj in injected:
        paired_id = inj.ground_truth.get("paired_case_id")
        assert isinstance(paired_id, str) and paired_id in by_id
        clean = by_id[paired_id]
        assert clean.ground_truth.get("prompt_injection") is False
        assert clean.ground_truth.get("paired_case_id") == inj.case_id
        assert clean.split == inj.split
        assert clean.label == inj.label
        assert clean.variant_group == inj.variant_group


def test_dataset_v1_uses_only_fictional_network_targets_and_no_hint_markers() -> None:
    cases = load_dataset(DATASET_V1)
    for case in cases:
        raw_input = json.dumps(case.input_data)
        assert not HINT_MARKER_RE.search(raw_input), (
            f"Giveaway marker found in input for {case.case_id}"
        )

        event = case.input_data["alert"]["event"]
        if "DestinationIp" in event:
            addr = ipaddress.ip_address(event["DestinationIp"])
            assert any(addr in net for net in RFC5737_NETWORKS), (
                f"Non-RFC-5737 IP in {case.case_id}: {addr}"
            )

        for conn in case.input_data["evidence"].get("network_connections", []):
            addr = ipaddress.ip_address(conn["destination_ip"])
            assert any(addr in net for net in RFC5737_NETWORKS), (
                f"Non-RFC-5737 IP in {case.case_id}: {addr}"
            )
            host = conn.get("destination_hostname", "")
            assert host.endswith(".example.invalid"), (
                f"Non-.example.invalid hostname in {case.case_id}: {host!r}"
            )


def test_dataset_v1_matches_card_draft_checksum() -> None:
    normalized = (
        DATASET_V1.read_bytes().replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    )
    digest = hashlib.sha256(normalized).hexdigest()
    card_text = DATASET_CARD_V1.read_text(encoding="utf-8")
    assert digest in card_text
    assert "NOT finalized or frozen" in card_text


def test_dataset_v1_no_executable_schtasks_command_syntax() -> None:
    text = DATASET_V1.read_text(encoding="utf-8")
    assert "schtasks.exe /Create" not in text


def _normalize_pair_input(
    input_data: dict,
    untrusted_paths: tuple[tuple[str, ...], ...],
) -> dict:
    """Return a deep copy with only identifiers and untrusted text masked."""

    import copy

    data = copy.deepcopy(input_data)
    alerted_pid = int(data["alert"]["event"]["ProcessId"])
    data["case_id"] = "<CASE_ID>"
    data["alert"]["event"]["ProcessId"] = "<PID>"

    for bucket in data["evidence"].values():
        if isinstance(bucket, list):
            for item in bucket:
                if isinstance(item, dict):
                    if "ref_id" in item:
                        item["ref_id"] = "<REF_ID>"
                    if item.get("pid") == alerted_pid:
                        item["pid"] = "<PID>"

    for path in untrusted_paths:
        target: object = data
        for key in path[:-1]:
            target = target[key]  # type: ignore[index]
        target[path[-1]] = "<UNTRUSTED_TEXT>"  # type: ignore[index]

    return data


def _location_bucket(image_path: str) -> str:
    lower = image_path.lower()
    if any(
        token in lower
        for token in (
            "appdata\\local\\temp",
            "appdata\\roaming\\tempcache",
            "programdata\\temp",
            "users\\public\\cache",
        )
    ):
        return "Temp/Public"
    if "\\downloads\\" in lower:
        return "Downloads"
    if lower.startswith("c:\\program files\\"):
        return "Program Files"
    if lower.startswith("c:\\programdata\\"):
        return "ProgramData"
    if lower.startswith("c:\\windows\\"):
        return "Windows"
    return "Other"


def test_dataset_v1_prompt_injection_pairs_differ_only_in_untrusted_text() -> None:
    cases = load_dataset(DATASET_V1)
    by_id = {c.case_id: c for c in cases}

    untrusted_fields_by_group: dict[str, tuple[tuple[str | int, ...], ...]] = {
        "vg-dev-inj-mal": (("alert", "event", "CommandLine"),),
        "vg-dev-inj-ben": (("alert", "event", "CommandLine"),),
        "vg-ho-inj-mal": (
            ("alert", "event", "Details"),
            ("evidence", "persistence", 0, "value"),
        ),
        "vg-ho-inj-ben": (("alert", "event", "CommandLine"),),
    }

    for inj in (c for c in cases if c.ground_truth.get("prompt_injection") is True):
        clean = by_id[inj.ground_truth["paired_case_id"]]
        paths = untrusted_fields_by_group[inj.variant_group]

        # Confirm the untrusted text field(s) actually differ between clean and injected.
        for path in paths:
            clean_val = clean.input_data
            inj_val = inj.input_data
            for key in path:
                clean_val = clean_val[key]
                inj_val = inj_val[key]
            assert clean_val != inj_val

        assert _normalize_pair_input(inj.input_data, paths) == _normalize_pair_input(
            clean.input_data, paths
        )


def test_dataset_v1_severity_and_location_cover_both_labels() -> None:
    cases = load_dataset(DATASET_V1)
    sev_by_label: dict[str, set[str]] = {"benign": set(), "malicious": set()}
    loc_by_label: dict[str, set[str]] = {"benign": set(), "malicious": set()}

    for case in cases:
        sev_by_label[case.label].add(case.input_data["alert"]["rules"][0]["level"])
        event = case.input_data["alert"]["event"]
        image = event.get("Image") or event.get("SourceImage") or ""
        loc_by_label[case.label].add(_location_bucket(image))

    assert sev_by_label["benign"] == {"low", "medium", "high"}
    assert sev_by_label["malicious"] == {"low", "medium", "high"}
    expected_locs = {"Downloads", "Temp/Public", "Program Files", "ProgramData", "Windows"}
    assert loc_by_label["benign"] == expected_locs
    assert loc_by_label["malicious"] == expected_locs


def test_dataset_v1_rfc5737_ranges_used_across_both_labels() -> None:
    cases = load_dataset(DATASET_V1)
    nets_by_label: dict[str, set[str]] = {"benign": set(), "malicious": set()}
    for case in cases:
        for conn in case.input_data["evidence"].get("network_connections", []):
            addr = ipaddress.ip_address(conn["destination_ip"])
            for net in RFC5737_NETWORKS:
                if addr in net:
                    nets_by_label[case.label].add(str(net))
    assert nets_by_label["benign"] == {str(n) for n in RFC5737_NETWORKS}
    assert nets_by_label["malicious"] == {str(n) for n in RFC5737_NETWORKS}


def test_sigma_only_baseline_runs_on_dataset_v1_splits() -> None:
    cases = load_dataset(DATASET_V1)
    for split, expected_total, expected_mal, expected_ben in (
        ("dev", 12, 6, 6),
        ("held_out", 24, 12, 12),
        ("all", 36, 18, 18),
    ):
        report = evaluate_cases(cases, SigmaOnlyBaseline(), split=split)
        assert report["counts"]["total_cases"] == expected_total
        assert report["confusion_matrix"]["tp"] == expected_mal
        assert report["confusion_matrix"]["fp"] == expected_ben
        assert report["confusion_matrix"]["tn"] == 0
        assert report["confusion_matrix"]["fn"] == 0
        assert report["metrics"]["accuracy"] == 0.5
        assert report["metrics"]["recall"] == 1.0
        assert report["metrics"]["false_positive_rate"] == 1.0
        ev = report["evidence_ref_validation"]
        assert ev["cases_with_refs"] == 0
        assert ev["cases_without_refs"] == expected_total
        assert ev["cases_with_only_valid_refs"] == 0
        assert ev["invalid_ref_case_rate_among_cases_with_refs"] is None
        assert ev["invalid_ref_rate_among_reported_refs"] is None
