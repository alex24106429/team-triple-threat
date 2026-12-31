# Kestrel Triage Benchmark (Phase 1)

Minimal offline benchmark framework for **GitHub issue #25**, aligned with the
T4 section of [TESTPLAN_TEAMTRIPLETHREAT.md](../TESTPLAN_TEAMTRIPLETHREAT.md).

> **Scope note:** Phase 1 evaluates predictors against **synthetic alert
> fixtures** only. It does **not** benchmark the live `sigmatch` Sigma detection
> engine, does **not** execute malware or real malicious commands, and does
> **not** call external LLM APIs. The full 30–50 case dataset and live AI
> triage comparison are out of scope for Phase 1.

## Layout

```text
benchmarks/
  dataset_pilot.jsonl          # 7 fictional synthetic pilot cases
  triage_benchmark/
    schema.py                  # Dataset validation + strict input/label separation
    baselines.py               # TriagePredictor protocol + SigmaOnlyBaseline
    evaluator.py               # T4 metrics, monotonic latency, JSON/text reports
    cli.py / __main__.py       # CLI entrypoint runnable from repository root
  tests/
    test_schema.py             # Schema, leakage, and separation unit tests
    test_evaluator.py          # Metrics, uncertain/error, grounding, fallback tests
```

## Dataset format

Each line of a `.jsonl` dataset is a JSON object with exactly two top-level
keys:

- `input`: the only data passed to a `TriagePredictor` (exact top-level keys:
  `case_id`, `alert`, `evidence`). Unexpected top-level keys are rejected.
  Ground-truth keys (`ground_truth`, `ground_truth_label`, `label`, `split`,
  `variant_group`, `expected_evidence_refs`, `expected_verdict`, `notes`) are
  rejected recursively inside any nested mapping or sequence in `input`.
- `ground_truth`: evaluator-only metadata (`label`, `split`, `variant_group`,
  `category`, `expected_evidence_refs`, `notes`).

Cross-case validation enforces unique `case_id` values and rejects split
leakage where the same `variant_group` appears in both `dev` and `held_out`.

## Metric definitions and denominators

| Metric | Formula & Denominator | Notes |
| :--- | :--- | :--- |
| `accuracy` | `(TP + TN) / total_cases` | `uncertain` and `error` count as **non-correct** and are never excluded. |
| `coverage` | `(TP + FP + TN + FN) / total_cases` | Reported separately so abstentions cannot hide poor coverage. |
| `precision` | `TP / (TP + FP)` | Denominator is predicted binary positives; interpret alongside `coverage`. |
| `recall` | `TP / ground_truth_malicious` | Denominator includes **all** malicious cases (including `uncertain`/`error`). |
| `false_negative_rate` | `(FN + uncertain_on_malicious + error_on_malicious) / ground_truth_malicious` | Equals `1 - recall`. |
| `false_positive_rate` | `FP / ground_truth_benign` | Denominator includes **all** benign cases. |
| `latency_ms` | `median`, `max` | Measured in the evaluator with `time.perf_counter()` around `predict()`. |
| `evidence_ref_validation` | `invalid_ref_case_rate` | **Structural check of deduplicated `evidence_refs` only**: verifies that unique reported references exist in `input.evidence`. Duplicate refs are counted separately (`duplicate_refs_ignored`). Does **not** verify semantic grounding of explanation text. |
| `reported_fallback_safe_rate` | `reported_fallback_safe_count / failure_cases` | Tracks predictor-reported `fallback_safe=True` flags on failure cases (`status != "ok"`). Exceptions and invalid outputs are never assumed safe; `verified_fallback_safe_*` remains `None` because runtime/UI safety requires separate verification (T4-05). |

## Baseline definition

`SigmaOnlyBaseline` implements the T4 baseline rule on synthetic alert
fixtures: any fixture containing at least one matched Sigma rule is predicted
as `malicious`; fixtures with no matched rules are predicted as `benign`.
This does not execute or evaluate the live `sigmatch` detection engine.

## Usage (from repository root)

```powershell
# Run Sigma-only baseline on all 7 synthetic pilot cases
python -m benchmarks.triage_benchmark

# Evaluate only the held_out split and output JSON
python -m benchmarks.triage_benchmark --split held_out --format json

# Run unit tests
python -m pytest benchmarks/tests -v
```

## Integrating the future AI triage agent

Implement the `TriagePredictor` protocol in `baselines.py`:

```python
class MyAgentPredictor:
    name = "my_ai_agent_v1"

    def predict(self, case_input: Mapping[str, Any]) -> TriageResult:
        ...
```

Pass the instance to `evaluate_cases(cases, predictor, split="held_out")` to
produce a report with the exact same metrics and schema as the baseline.
