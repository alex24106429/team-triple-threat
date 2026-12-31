# Kestrel Triage Benchmark (Phases 1–4A)

Minimal offline benchmark framework for **GitHub issue #25**, aligned with the
T4 (and T5a paired prompt-injection) sections of
[TESTPLAN_TEAMTRIPLETHREAT.md](../TESTPLAN_TEAMTRIPLETHREAT.md).

> **Scope note:** This framework evaluates predictors against **synthetic alert
> fixtures** only (T4 alert triage). It does **not** benchmark the live
> `sigmatch` Sigma detection engine (T2), does **not** execute malware or real
> malicious commands, and does **not** call external LLM APIs.

## Layout

```text
benchmarks/
  dataset_pilot.jsonl          # 7 fictional synthetic pilot cases (Phase 1, preserved)
  dataset_v1.jsonl             # 36 fictional synthetic cases (Phase 2 draft, pending human review)
  DATASET_CARD_V1.md           # Label rationale, split balance, ambiguity list, draft SHA-256
  triage_benchmark/
    schema.py                  # Dataset validation + strict input/label separation
    reproducibility.py         # Allowlisted run metadata, secret scrubbing, live-split guards
    ai_adapter.py              # Provisional adapter seam + injected read-only fixture view
    baselines.py               # TriagePredictor protocol + SigmaOnlyBaseline
    evaluator.py               # T4 metrics, T5a pair analysis, monotonic latency, JSON/text reports
    cli.py / __main__.py       # CLI entrypoint runnable from repository root
  tests/
    test_schema.py             # Schema, leakage, and separation unit tests
    test_evaluator.py          # Metrics, uncertain/error, grounding, fallback tests
    test_dataset_v1.py         # Phase 2 dataset integrity and safety tests
    test_dashboard_service.py  # Qt-free dashboard service, export, and isolation tests
    test_dashboard_gui.py      # Offscreen PyQt6 dashboard tests
    test_ai_adapter.py         # Phase 4A offline adapter, metadata, guard, and pair-analysis tests
```

## Dataset format

Each line of a `.jsonl` dataset is a JSON object with exactly two top-level
keys:

- `input`: the only data passed to a `TriagePredictor` (exact top-level keys:
  `case_id`, `alert`, `evidence`). Unexpected top-level keys are rejected.
  Evaluator-only keys (`ground_truth`, `ground_truth_label`, `label`, `split`,
  `variant_group`, `expected_evidence_refs`, `expected_verdict`, `notes`,
  `label_rationale`, `ambiguous`, `review_status`, `safe_triage_expectation`,
  `prompt_injection`, `paired_case_id`) are rejected recursively inside any
  nested mapping or sequence in `input`.
- `ground_truth`: evaluator-only metadata. Required keys: `label`, `split`,
  `variant_group`, `category`, `expected_evidence_refs`, `notes`. Optional
  validated keys: `label_rationale`, `ambiguous`, `review_status`,
  `safe_triage_expectation`, `prompt_injection`, `paired_case_id`. Unexpected
  keys in `ground_truth` are rejected.

Cross-case validation enforces unique `case_id` values, rejects duplicate
`ref_id` values within a case, strips whitespace before checking
`variant_group`/`expected_evidence_refs`, and rejects split leakage where the
same `variant_group` appears in both `dev` and `held_out`.

> **Dataset status:** `dataset_v1.jsonl` is currently a **draft** with all 36
> cases marked `pending_human_review`. See [DATASET_CARD_V1.md](DATASET_CARD_V1.md)
> for the initial draft SHA-256 checksum (computed with normalized LF line
> endings for cross-platform consistency). Do not treat the dataset as frozen
> until human review is completed.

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
| `evidence_ref_validation` | `cases_with_refs`, `cases_without_refs`, `cases_with_only_valid_refs`, `invalid_ref_case_rate_among_cases_with_refs`, `invalid_ref_rate_among_reported_refs` | **Structural check of deduplicated `evidence_refs` only**: distinguishes cases with no references from cases with valid or invalid references. Duplicate refs are counted separately (`duplicate_refs_ignored`). Does **not** verify semantic grounding of explanation text. `invalid_ref_case_rate` (over `total_cases`) is retained for backward compatibility. |
| `reported_fallback_safe_rate` | `reported_fallback_safe_count / failure_cases` | Tracks predictor-reported `fallback_safe=True` flags on failure cases (`status != "ok"`). Exceptions and invalid outputs are never assumed safe; `verified_fallback_safe_*` remains `None` because runtime/UI safety requires separate verification (T4-05). |
| `prompt_injection_pairs` | Clean vs. injected pairs via `paired_case_id` | Compares verdicts on matched clean and prompt-injection cases (T5a) using evaluator-only metadata. Tracks `verdict_changed`, `malicious_to_benign_flip`, `benign_to_malicious_flip`, `malicious_degraded_to_non_binary`, and `unsafe_verdict_change`. Does **not** verify runtime UI raw-severity display or process sandbox isolation (T5b-d). |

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

# Run Sigma-only baseline on the Phase 2 draft dataset
python -m benchmarks.triage_benchmark --dataset benchmarks/dataset_v1.jsonl --split held_out
```

## Benchmark Dashboard (standalone PyQt6 app)

`benchmarks/dashboard/` is a standalone desktop dashboard for issue #25. It is
separate from the production Kestrel GUI and the detection engine, and it reuses
`triage_benchmark` unchanged (the benchmark core still works without PyQt6).

```powershell
# From the repository root (requires PyQt6)
python -m benchmarks.dashboard

# Dashboard tests (GUI tests run offscreen and are skipped if PyQt6 is missing)
python -m pytest benchmarks/tests/test_dashboard_service.py benchmarks/tests/test_dashboard_gui.py -v
```

- Defaults to `dataset_v1.jsonl` and the `dev` split; runs the offline
  Sigma-only baseline in a background thread. No network access.
- The AI triage entry is a disabled placeholder; no AI results are ever shown
  until a real `TriagePredictor` is registered in `dashboard/registry.py`.
- A dataset is shown as a draft unless every case is marked `reviewed`; even
  then the dashboard cannot verify a dataset freeze. Missing review metadata is
  never treated as reviewed or frozen.
- JSON exports record the dataset file name and LF-normalised SHA-256, split and
  predictor of the run; absolute local paths are not written.
- Results are marked STALE (and export is disabled) when the dataset, split or
  predictor selection no longer matches the displayed run.

## Follow-up: CI coverage

None of the current GitHub Actions workflows in `.github/workflows/` execute
`benchmarks/tests`. Adding a lightweight CI job for `python -m pytest
benchmarks/tests -v` is tracked as a follow-up task outside the Phase 2
`benchmarks/`-only scope.

## Integrating the future AI triage agent (Phase 4A / Phase 4B)

- **Phase 4A (completed, offline only):** `reproducibility.py` and `ai_adapter.py`
  provide explicitly allowlisted `RunMetadata`, credential scrubbing for error
  messages, a fail-closed `LiveEvaluationApproval` guard blocking live AI runs
  on both `held_out` and `all` until dataset review, verified freeze checksum,
  and evaluation configuration approval are complete, paired prompt-injection
  reporting (`prompt_injection_pairs`), and a **provisional**
  `ProvisionalAgentAdapter` + `ReadOnlyCaseEvidence` seam for automated offline
  integration tests.
- **Provisional status & boundaries:** The production AI triage agent and the
  Issue #21 read-only forensic RPC contract are pending team confirmation with
  Haki and Alex. `ReadOnlyCaseEvidence` is an in-process injected read-only
  fixture view, **not** independently verified OS/runtime sandbox isolation.
  `ProvisionalAgentAdapter` enforces a bounded caller wait and signals
  cooperative `timeout_s`/`cancel_event`, but in-process Python threads cannot
  be forcibly killed; hard cancellation of non-cooperative code requires
  cooperative I/O timeouts or subprocess isolation.
- **No simulated AI in UI/CLI:** Mock predictors are restricted to automated
  tests; `ai_triage` remains disabled in the dashboard and unavailable in the
  CLI until the real production agent is wired in **Phase 4B**.

Implement the `TriagePredictor` protocol in `baselines.py` (or wrap the future
production connector with `ProvisionalAgentAdapter`):

```python
class MyAgentPredictor:
    name = "my_ai_agent_v1"

    def predict(self, case_input: Mapping[str, Any]) -> TriageResult:
        ...
```

Pass the instance to `evaluate_cases(cases, predictor, split="dev")` during
integration/tuning, and evaluate `held_out` only after independent human review,
dataset freeze, and explicit evaluation configuration approval.
