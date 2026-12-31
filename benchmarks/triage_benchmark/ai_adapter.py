"""Provisional offline-testable adapter seam for future AI triage integration.

IMPORTANT — PROVISIONAL STATUS (Phase 4A):
    The production AI triage agent (Haki) and the read-only forensic RPC
    contract (Issue #21, Arbër/Alex/Haki) are not yet finalized or implemented
    in the repository.  Accordingly, :class:`ReadOnlyCaseEvidence` and
    :class:`ProvisionalTriageCallable` are **provisional adapter seams** only.
    They deliberately avoid locking in unagreed production RPC schemas or
    duplicating production AI triage logic.

ISOLATION LIMITATION:
    :class:`ReadOnlyCaseEvidence` provides an **in-process injected read-only
    fixture view** built strictly from ``to_predictor_input(case)``.  It is
    NOT independently verified OS/process runtime sandbox isolation.

TIMEOUT LIMITATION:
    :class:`ProvisionalAgentAdapter` enforces a bounded wall-clock wait on the
    caller side and passes both remaining ``timeout_s`` and a cooperative
    ``cancel_event`` to the wrapped callable.  Standard Python threads cannot
    be forcibly killed: if a non-cooperative callee ignores ``timeout_s`` and
    ``cancel_event``, its daemon thread may continue running in the background
    after the adapter returns ``status="timeout"``.  Hard cancellation of
    untrusted or non-cooperative code requires cooperative I/O timeouts or an
    isolated subprocess (Phase 4B / Stage 2).
"""

from __future__ import annotations

import copy
import math
import threading
import time
from dataclasses import dataclass
from typing import Any, Mapping, Protocol, runtime_checkable

from .baselines import ALLOWED_RESULT_STATUSES, TriageResult
from .reproducibility import (
    EXECUTION_MODE_MOCKED_INTEGRATION,
    ISOLATION_INJECTED_READ_ONLY_FIXTURE,
    RunMetadata,
    sanitize_error_message,
    sanitize_run_metadata,
)
from .schema import (
    ALLOWED_VERDICTS,
    FORBIDDEN_INPUT_KEYS,
    REQUIRED_INPUT_KEYS,
    extract_evidence_ref_ids,
)

PROVISIONAL_CONTRACT_STATUS = (
    "provisional_phase_4a_pending_team_confirmation_with_haki_and_alex"
)

TIMEOUT_ENFORCEMENT_NOTE = (
    "Enforces bounded caller wait with cooperative timeout_s and cancel_event. "
    "In-process Python threads cannot be forcibly terminated; hard cancellation "
    "of non-cooperative callees requires cooperative I/O timeouts or subprocess "
    "isolation."
)


class ProviderFailureError(RuntimeError):
    """Structured failure raised by a wrapped provider or agent connector."""

    def __init__(
        self,
        message: str,
        *,
        retryable: bool = False,
        status: str = "api_error",
        fallback_safe: bool = False,
    ) -> None:
        super().__init__(message)
        self.retryable = bool(retryable)
        self.status = status if status in {"timeout", "api_error", "invalid_output"} else "api_error"
        self.fallback_safe = bool(fallback_safe)


class TransientProviderError(ProviderFailureError):
    """Retryable transient provider failure (e.g., HTTP 429, 5xx, transient timeout)."""

    def __init__(
        self,
        message: str,
        *,
        status: str = "api_error",
        fallback_safe: bool = False,
    ) -> None:
        super().__init__(
            message,
            retryable=True,
            status=status,
            fallback_safe=fallback_safe,
        )


def _assert_clean_case_input(case_input: Mapping[str, Any]) -> None:
    if not isinstance(case_input, Mapping):
        raise ValueError("case_input must be a mapping")
    keys = set(case_input.keys())
    if keys != REQUIRED_INPUT_KEYS:
        raise ValueError(
            f"case_input keys must be exactly {sorted(REQUIRED_INPUT_KEYS)}, got {sorted(keys)}"
        )

    def _scan(node: Any, path: str) -> None:
        if isinstance(node, Mapping):
            for k, v in node.items():
                if isinstance(k, str) and k in FORBIDDEN_INPUT_KEYS:
                    raise ValueError(f"Forbidden evaluator key {k!r} found at {path}")
                _scan(v, f"{path}.{k}")
        elif isinstance(node, (list, tuple, set, frozenset)):
            for idx, item in enumerate(node):
                _scan(item, f"{path}[{idx}]")

    _scan(case_input, "case_input")


class ReadOnlyCaseEvidence:
    """Provisional in-process read-only fixture view scoped to one benchmark case.

    NOTE: This is an injected Python read-only interface for offline fixtures,
    NOT independently verified runtime/OS sandbox isolation.  All returned data
    is defensively deep-copied so callers cannot mutate benchmark fixtures.
    """

    isolation_boundary: str = ISOLATION_INJECTED_READ_ONLY_FIXTURE
    runtime_sandbox_verified: bool = False

    def __init__(
        self,
        case_input: Mapping[str, Any],
        *,
        max_calls: int = 50,
    ) -> None:
        _assert_clean_case_input(case_input)
        if not isinstance(max_calls, int) or isinstance(max_calls, bool) or max_calls < 1:
            raise ValueError("max_calls must be a positive integer")
        self._case_id = str(case_input["case_id"])
        self._alert = copy.deepcopy(dict(case_input["alert"]))
        self._evidence = copy.deepcopy(dict(case_input["evidence"]))
        self._ref_ids = tuple(sorted(extract_evidence_ref_ids(self._evidence)))
        self._max_calls = max_calls
        self._calls = 0
        self._lock = threading.Lock()

    def _consume_call(self, expected_case_id: str | None = None) -> None:
        if expected_case_id is not None and str(expected_case_id) != self._case_id:
            raise PermissionError(
                "Access denied: requested case_id does not match the scoped alert."
            )
        with self._lock:
            if self._calls >= self._max_calls:
                raise RuntimeError(
                    f"Read-only fixture call budget exceeded (max_calls={self._max_calls})."
                )
            self._calls += 1

    @property
    def case_id(self) -> str:
        return self._case_id

    @property
    def call_count(self) -> int:
        with self._lock:
            return self._calls

    def get_alert(self, *, case_id: str | None = None) -> dict[str, Any]:
        """Return a defensive copy of the synthetic alert payload."""

        self._consume_call(case_id)
        return copy.deepcopy(self._alert)

    def get_evidence(self, *, case_id: str | None = None) -> dict[str, Any]:
        """Return a defensive copy of all synthetic evidence buckets."""

        self._consume_call(case_id)
        return copy.deepcopy(self._evidence)

    def get_evidence_bucket(
        self, bucket: str, *, case_id: str | None = None
    ) -> list[dict[str, Any]]:
        """Return a defensive copy of one evidence bucket (e.g., ``process_tree``)."""

        self._consume_call(case_id)
        if bucket not in self._evidence:
            raise KeyError(f"Unknown evidence bucket: {bucket!r}")
        return copy.deepcopy(self._evidence[bucket])

    def list_evidence_ref_ids(self, *, case_id: str | None = None) -> tuple[str, ...]:
        """Return the sorted tuple of valid ``ref_id`` values in this fixture."""

        self._consume_call(case_id)
        return self._ref_ids

    def snapshot(self, *, case_id: str | None = None) -> dict[str, Any]:
        """Return a full defensive copy of the scoped predictor input."""

        self._consume_call(case_id)
        return {
            "case_id": self._case_id,
            "alert": copy.deepcopy(self._alert),
            "evidence": copy.deepcopy(self._evidence),
        }


@runtime_checkable
class ProvisionalTriageCallable(Protocol):
    """Provisional callable seam for Phase 4A tests and future Phase 4B wiring."""

    def __call__(
        self,
        evidence: ReadOnlyCaseEvidence,
        *,
        timeout_s: float,
        cancel_event: threading.Event,
    ) -> TriageResult | Mapping[str, Any]: ...


@dataclass(frozen=True)
class AdapterPolicy:
    """Bounded execution limits for :class:`ProvisionalAgentAdapter`."""

    timeout_s: float = 30.0
    max_retries: int = 1
    retry_backoff_s: float = 0.25
    max_evidence_calls: int = 50
    min_interval_s: float = 0.0

    def __post_init__(self) -> None:
        if (
            not isinstance(self.timeout_s, (int, float))
            or isinstance(self.timeout_s, bool)
            or not math.isfinite(self.timeout_s)
            or self.timeout_s <= 0.0
        ):
            raise ValueError("timeout_s must be a finite number > 0")
        if (
            not isinstance(self.max_retries, int)
            or isinstance(self.max_retries, bool)
            or not (0 <= self.max_retries <= 5)
        ):
            raise ValueError("max_retries must be an integer between 0 and 5")
        if (
            not isinstance(self.retry_backoff_s, (int, float))
            or isinstance(self.retry_backoff_s, bool)
            or not math.isfinite(self.retry_backoff_s)
            or self.retry_backoff_s < 0.0
        ):
            raise ValueError("retry_backoff_s must be finite and >= 0")
        if (
            not isinstance(self.max_evidence_calls, int)
            or isinstance(self.max_evidence_calls, bool)
            or self.max_evidence_calls < 1
        ):
            raise ValueError("max_evidence_calls must be a positive integer")
        if (
            not isinstance(self.min_interval_s, (int, float))
            or isinstance(self.min_interval_s, bool)
            or not math.isfinite(self.min_interval_s)
            or self.min_interval_s < 0.0
        ):
            raise ValueError("min_interval_s must be finite and >= 0")


def _coerce_raw_output(raw: Any) -> TriageResult:
    """Strictly convert a TriageResult or dict into a sanitized TriageResult.

    Malformed responses always produce ``verdict='error', status='invalid_output',
    fallback_safe=False`` and never fabricate a binary verdict.
    """

    if isinstance(raw, TriageResult):
        verdict = raw.verdict
        confidence = raw.confidence
        evidence_refs = raw.evidence_refs
        explanation = raw.explanation
        status = raw.status
        fallback_safe = raw.fallback_safe
        error = raw.error
    elif isinstance(raw, Mapping):
        if "verdict" not in raw:
            return TriageResult(
                verdict="error",
                status="invalid_output",
                fallback_safe=False,
                error="Missing required field 'verdict' in triage response.",
            )
        verdict = raw.get("verdict")
        confidence = raw.get("confidence", None)
        evidence_refs = raw.get("evidence_refs", [])
        explanation = raw.get("explanation", "")
        status = raw.get("status", "ok")
        fallback_safe = raw.get("fallback_safe", False)
        error = raw.get("error", None)
    else:
        return TriageResult(
            verdict="error",
            status="invalid_output",
            fallback_safe=False,
            error=sanitize_error_message(
                f"Expected TriageResult or mapping, got {type(raw).__name__}."
            ),
        )

    if not isinstance(status, str) or status not in ALLOWED_RESULT_STATUSES:
        return TriageResult(
            verdict="error",
            status="invalid_output",
            fallback_safe=False,
            error=sanitize_error_message(f"Invalid status value: {status!r}."),
        )
    if not isinstance(verdict, str) or verdict not in ALLOWED_VERDICTS:
        return TriageResult(
            verdict="error",
            status="invalid_output",
            fallback_safe=False,
            error=sanitize_error_message(f"Invalid verdict value: {verdict!r}."),
        )
    if status != "ok" and verdict in {"malicious", "benign"}:
        return TriageResult(
            verdict="error",
            status="invalid_output",
            fallback_safe=False,
            error=(
                f"Non-ok status {status!r} cannot carry binary verdict {verdict!r}."
            ),
        )
    if verdict == "error" and status == "ok":
        return TriageResult(
            verdict="error",
            status="invalid_output",
            fallback_safe=False,
            error="Inconsistent response: verdict='error' cannot have status='ok'.",
        )
    if not isinstance(fallback_safe, bool):
        return TriageResult(
            verdict="error",
            status="invalid_output",
            fallback_safe=False,
            error="fallback_safe must be a boolean.",
        )
    if not isinstance(explanation, str):
        return TriageResult(
            verdict="error",
            status="invalid_output",
            fallback_safe=False,
            error="explanation must be a string.",
        )
    if error is not None and not isinstance(error, str):
        return TriageResult(
            verdict="error",
            status="invalid_output",
            fallback_safe=False,
            error="error must be a string or None.",
        )
    if confidence is not None:
        if not isinstance(confidence, (int, float)) or isinstance(confidence, bool):
            return TriageResult(
                verdict="error",
                status="invalid_output",
                fallback_safe=False,
                error="confidence must be a finite float in [0.0, 1.0] or None.",
            )
        confidence = float(confidence)
        if not math.isfinite(confidence) or not (0.0 <= confidence <= 1.0):
            return TriageResult(
                verdict="error",
                status="invalid_output",
                fallback_safe=False,
                error="confidence must be finite and within [0.0, 1.0].",
            )
    if not isinstance(evidence_refs, list) or not all(
        isinstance(item, str) and item.strip() for item in evidence_refs
    ):
        return TriageResult(
            verdict="error",
            status="invalid_output",
            fallback_safe=False,
            error="evidence_refs must be a list of non-empty strings.",
        )

    return TriageResult(
        verdict=verdict,
        confidence=confidence,
        evidence_refs=[item.strip() for item in evidence_refs],
        explanation=explanation,
        status=status,
        fallback_safe=fallback_safe,
        error=sanitize_error_message(error) if error is not None else None,
    )


class ProvisionalAgentAdapter:
    """Thin provisional ``TriagePredictor`` adapter with bounded wait & retries.

    Intended for offline integration testing in Phase 4A and as a minimal seam
    for wiring Haki's production triage agent in Phase 4B without duplicating
    production AI logic.
    """

    def __init__(
        self,
        agent_fn: ProvisionalTriageCallable,
        *,
        name: str = "provisional_ai_adapter",
        policy: AdapterPolicy | None = None,
        metadata: RunMetadata | Mapping[str, Any] | None = None,
    ) -> None:
        if not callable(agent_fn):
            raise TypeError("agent_fn must be callable")
        self._agent_fn = agent_fn
        self.name = str(name or "provisional_ai_adapter")
        self.policy = policy or AdapterPolicy()
        self._last_call_finished: float | None = None
        self._orphaned_timeout_threads = 0

        base_meta: dict[str, Any]
        if isinstance(metadata, RunMetadata):
            base_meta = metadata.to_allowlisted_dict()
        elif isinstance(metadata, Mapping):
            base_meta = dict(metadata)
        else:
            base_meta = {"execution_mode": EXECUTION_MODE_MOCKED_INTEGRATION}

        merged_settings = dict(base_meta.get("inference_settings") or {})
        merged_settings.setdefault("timeout_s", self.policy.timeout_s)
        merged_settings.setdefault("max_retries", self.policy.max_retries)
        merged_settings.setdefault("min_interval_s", self.policy.min_interval_s)

        base_meta["inference_settings"] = merged_settings
        base_meta["evidence_isolation_boundary"] = ISOLATION_INJECTED_READ_ONLY_FIXTURE
        base_meta["timeout_enforcement_note"] = TIMEOUT_ENFORCEMENT_NOTE
        base_meta["provisional_contract"] = True
        self.run_metadata = sanitize_run_metadata(base_meta)

    @property
    def orphaned_timeout_threads(self) -> int:
        """Count of timed-out worker threads still running when the wait expired."""

        return self._orphaned_timeout_threads

    def _invoke_with_bounded_wait(
        self,
        evidence: ReadOnlyCaseEvidence,
        remaining_s: float,
    ) -> tuple[bool, Any, BaseException | None, bool]:
        """Run one attempt with bounded caller wait and cooperative cancel_event.

        Returns ``(finished, value, exception, thread_still_alive)``.
        Does NOT block waiting for a hung daemon thread after *remaining_s*.
        """

        cancel_event = threading.Event()
        done = threading.Event()
        outcome: dict[str, Any] = {"value": None, "exc": None}

        def _worker() -> None:
            try:
                outcome["value"] = self._agent_fn(
                    evidence,
                    timeout_s=remaining_s,
                    cancel_event=cancel_event,
                )
            except BaseException as exc:  # noqa: BLE001
                outcome["exc"] = exc
            finally:
                done.set()

        thread = threading.Thread(
            target=_worker,
            name=f"triage-adapter-{evidence.case_id}",
            daemon=True,
        )
        thread.start()
        finished = done.wait(timeout=max(0.0, remaining_s))
        if not finished:
            cancel_event.set()
            # Give a cooperative callee a tiny grace window to unwind.
            done.wait(timeout=0.01)
            still_alive = thread.is_alive()
            if still_alive:
                self._orphaned_timeout_threads += 1
            return False, None, None, still_alive
        return True, outcome["value"], outcome["exc"], False

    def predict(self, case_input: Mapping[str, Any]) -> TriageResult:
        """Evaluate one sanitized synthetic case within the configured policy."""

        try:
            evidence = ReadOnlyCaseEvidence(
                case_input, max_calls=self.policy.max_evidence_calls
            )
        except ValueError as exc:
            return TriageResult(
                verdict="error",
                status="invalid_output",
                fallback_safe=False,
                error=sanitize_error_message(f"Invalid predictor input: {exc}"),
            )

        if self.policy.min_interval_s > 0.0 and self._last_call_finished is not None:
            elapsed_since_last = time.monotonic() - self._last_call_finished
            wait_needed = self.policy.min_interval_s - elapsed_since_last
            if wait_needed > 0.0:
                time.sleep(wait_needed)

        deadline = time.monotonic() + self.policy.timeout_s
        attempts = self.policy.max_retries + 1
        last_error_result: TriageResult | None = None

        try:
            for attempt in range(attempts):
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    return last_error_result or TriageResult(
                        verdict="error",
                        status="timeout",
                        fallback_safe=False,
                        error=f"Case deadline of {self.policy.timeout_s:.2f}s exceeded.",
                    )

                attempt_evidence = (
                    evidence
                    if attempt == 0
                    else ReadOnlyCaseEvidence(
                        case_input, max_calls=self.policy.max_evidence_calls
                    )
                )
                finished, value, exc, still_alive = self._invoke_with_bounded_wait(
                    attempt_evidence, remaining
                )

                if not finished:
                    # Do not spawn extra overlapping threads if the callee ignored
                    # cooperative cancellation and is still running in the background.
                    detail = (
                        f"Timed out after {self.policy.timeout_s:.2f}s; cooperative "
                        "cancel_event was signaled"
                    )
                    if still_alive:
                        detail += (
                            " (background Python thread still running; hard "
                            "in-process thread termination is unsupported)."
                        )
                    else:
                        detail += " and worker exited."
                    return TriageResult(
                        verdict="error",
                        status="timeout",
                        fallback_safe=False,
                        error=sanitize_error_message(detail),
                    )

                if exc is not None:
                    if isinstance(exc, TimeoutError):
                        last_error_result = TriageResult(
                            verdict="error",
                            status="timeout",
                            fallback_safe=False,
                            error=sanitize_error_message(
                                f"TimeoutError: {exc}"
                            ),
                        )
                        retryable = True
                    elif isinstance(exc, ProviderFailureError):
                        last_error_result = TriageResult(
                            verdict="error",
                            status=exc.status,
                            fallback_safe=exc.fallback_safe,
                            error=sanitize_error_message(
                                f"{type(exc).__name__}: {exc}"
                            ),
                        )
                        retryable = exc.retryable
                    else:
                        return TriageResult(
                            verdict="error",
                            status="api_error",
                            fallback_safe=False,
                            error=sanitize_error_message(
                                f"{type(exc).__name__}: {exc}"
                            ),
                        )

                    has_more_attempts = attempt + 1 < attempts
                    if not retryable or not has_more_attempts:
                        return last_error_result

                    backoff = self.policy.retry_backoff_s * (2**attempt)
                    remaining_after = deadline - time.monotonic()
                    if remaining_after <= 0.0:
                        return last_error_result
                    if backoff > 0.0:
                        time.sleep(min(backoff, remaining_after))
                    continue

                return _coerce_raw_output(value)
        finally:
            self._last_call_finished = time.monotonic()

        return last_error_result or TriageResult(
            verdict="error",
            status="api_error",
            fallback_safe=False,
            error="Predictor failed without returning a result.",
        )
