"""Reproducibility metadata allowlisting, error sanitization, and live-split guards.

This module is Qt-free and uses only the Python standard library (no network or
production Kestrel imports).  It defines:

* Strictly allowlisted run metadata so secrets/credentials cannot leak into
  benchmark reports or exports.
* Credential/token scrubbing for error strings.
* LF-normalized dataset SHA-256 fingerprinting consistent with
  ``DATASET_CARD_V1.md``.
* Fail-closed guards preventing future live AI evaluations from running on
  ``held_out`` or ``all`` splits before independent dataset review, verified
  freeze checksum confirmation, and evaluation configuration approval.
"""

from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

from .schema import BenchmarkCase

EXECUTION_MODE_OFFLINE_BASELINE = "offline_baseline"
EXECUTION_MODE_MOCKED_INTEGRATION = "mocked_integration"
EXECUTION_MODE_LIVE_PROVIDER = "live_provider"

ALLOWED_EXECUTION_MODES = frozenset(
    {
        EXECUTION_MODE_OFFLINE_BASELINE,
        EXECUTION_MODE_MOCKED_INTEGRATION,
        EXECUTION_MODE_LIVE_PROVIDER,
    }
)

ISOLATION_NONE_BASELINE = "none_offline_baseline"
ISOLATION_INJECTED_READ_ONLY_FIXTURE = "injected_read_only_fixture"
ALLOWED_ISOLATION_BOUNDARIES = frozenset(
    {
        ISOLATION_NONE_BASELINE,
        ISOLATION_INJECTED_READ_ONLY_FIXTURE,
    }
)

ALLOWED_INFERENCE_SETTING_KEYS = frozenset(
    {
        "temperature",
        "top_p",
        "max_tokens",
        "seed",
        "timeout_s",
        "max_retries",
        "min_interval_s",
    }
)

GUARDED_LIVE_SPLITS = frozenset({"held_out", "all"})
MAX_METADATA_TEXT_LEN = 200
MAX_METADATA_NOTE_LEN = 400
MAX_ERROR_MESSAGE_LEN = 500

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_URL_SCHEME_RE = re.compile(r"^(https?)://([^/?#\s]+)(/[^?#\s]*)?(\?[^#\s]*)?(#\S*)?$", re.I)

# Conservative credential patterns scrubbed from error strings and metadata.
_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # Authorization headers / Bearer tokens
    (
        re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)([^\s,;\"'<>]+)"),
        r"\1<redacted>",
    ),
    (
        re.compile(r"(?i)\b(bearer\s+)([A-Za-z0-9._~+/=-]{8,})"),
        r"\1<redacted>",
    ),
    # Embedded URL credentials: scheme://user:pass@host
    (
        re.compile(r"(https?://)([^/\s:@]+:[^/\s@]+)(@)", re.I),
        r"\1<redacted>\3",
    ),
    # Common provider API key prefixes (OpenAI, OpenRouter, Anthropic, Groq, Google, HF)
    (
        re.compile(
            r"\b(?:sk-or-v1-|sk-proj-|sk-ant-|sk-|gsk_|hf_|AIza)[A-Za-z0-9_\-]{8,}\b"
        ),
        "<redacted>",
    ),
    # Explicit key/token/secret/password assignments or headers
    (
        re.compile(
            r"(?i)(\b(?:api[_-]?key|x-api-key|access[_-]?token|auth[_-]?token|"
            r"client[_-]?secret|secret[_-]?key|password|passwd|token)"
            r"\s*[:=]\s*[\"']?)([^\"'\s,;)}\]]+)"
        ),
        r"\1<redacted>",
    ),
    # Query parameters carrying credentials
    (
        re.compile(
            r"(?i)([?&](?:key|api[_-]?key|token|access_token|secret)=)([^&#\s]+)"
        ),
        r"\1<redacted>",
    ),
)


class LiveEvaluationGuardError(ValueError):
    """Raised when a live AI evaluation violates held_out/all freeze guards."""


def fingerprint_bytes(raw: bytes) -> str:
    """Compute LF-normalized SHA-256 checksum matching ``DATASET_CARD_V1.md``."""

    normalized = raw.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    return hashlib.sha256(normalized).hexdigest()


def fingerprint_dataset_file(path: str | Path) -> str:
    """Read a dataset file and return its LF-normalized SHA-256 digest."""

    return fingerprint_bytes(Path(path).read_bytes())


def _clean_single_line(value: str, *, max_len: int) -> str:
    cleaned = "".join(
        ch if (ord(ch) >= 32 and ord(ch) != 127) else " " for ch in value
    )
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3].rstrip() + "..."
    return cleaned


def sanitize_error_message(message: Any, *, max_len: int = MAX_ERROR_MESSAGE_LEN) -> str:
    """Scrub likely credentials/tokens and control chars from an error string."""

    if message is None:
        return ""
    text = str(message)
    for pattern, replacement in _SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    return _clean_single_line(text, max_len=max_len)


def sanitize_provider_identifier(value: Any) -> str | None:
    """Return a non-secret provider label or URL stripped of credentials/query."""

    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    match = _URL_SCHEME_RE.match(text)
    if match:
        scheme = match.group(1).lower()
        authority = match.group(2)
        if "@" in authority:
            authority = authority.rsplit("@", 1)[-1]
        path = (match.group(3) or "").rstrip("/")
        text = f"{scheme}://{authority}{path}"
    scrubbed = sanitize_error_message(text, max_len=MAX_METADATA_TEXT_LEN)
    return scrubbed or None


def _sanitize_optional_str(
    value: Any, *, max_len: int = MAX_METADATA_TEXT_LEN
) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        return None
    scrubbed = sanitize_error_message(value, max_len=max_len)
    return scrubbed or None


def _sanitize_sha256(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    candidate = value.strip().lower()
    if _SHA256_RE.match(candidate):
        return candidate
    return None


def sanitize_inference_settings(
    raw: Mapping[str, Any] | None,
) -> dict[str, int | float | bool | None]:
    """Keep only allowlisted primitive inference settings; drop all other keys."""

    if not isinstance(raw, Mapping):
        return {}
    clean: dict[str, int | float | bool | None] = {}
    for key in sorted(ALLOWED_INFERENCE_SETTING_KEYS):
        if key not in raw:
            continue
        val = raw[key]
        if val is None or isinstance(val, bool):
            clean[key] = val
        elif isinstance(val, int):
            clean[key] = val
        elif isinstance(val, float) and math.isfinite(val):
            clean[key] = round(val, 6)
    return clean


@dataclass(frozen=True)
class RunMetadata:
    """Explicitly allowlisted reproducibility metadata for a benchmark run."""

    execution_mode: str = EXECUTION_MODE_OFFLINE_BASELINE
    provider: str | None = None
    model: str | None = None
    prompt_version: str | None = None
    prompt_sha256: str | None = None
    agent_version: str | None = None
    inference_settings: Mapping[str, int | float | bool | None] = field(
        default_factory=dict
    )
    evidence_isolation_boundary: str = ISOLATION_NONE_BASELINE
    timeout_enforcement_note: str | None = None
    provisional_contract: bool = False

    def to_allowlisted_dict(self) -> dict[str, Any]:
        return sanitize_run_metadata(
            {
                "execution_mode": self.execution_mode,
                "provider": self.provider,
                "model": self.model,
                "prompt_version": self.prompt_version,
                "prompt_sha256": self.prompt_sha256,
                "agent_version": self.agent_version,
                "inference_settings": dict(self.inference_settings),
                "evidence_isolation_boundary": self.evidence_isolation_boundary,
                "timeout_enforcement_note": self.timeout_enforcement_note,
                "provisional_contract": self.provisional_contract,
            }
        )


def _isolation_note(boundary: str) -> str:
    if boundary == ISOLATION_INJECTED_READ_ONLY_FIXTURE:
        return (
            "In-process injected read-only fixture interface only. Does NOT "
            "constitute independently verified OS/process runtime sandbox isolation."
        )
    return (
        "Offline deterministic baseline over static synthetic fixtures; no "
        "external model or runtime sandbox is involved."
    )


def sanitize_run_metadata(raw: Mapping[str, Any] | RunMetadata | None) -> dict[str, Any]:
    """Project *raw* onto the strict allowlist of reproducibility metadata fields.

    Any unexpected key (for example ``api_key``, ``headers``, ``authorization``
    or arbitrary nested objects) is dropped before returning.
    """

    if isinstance(raw, RunMetadata):
        source: Mapping[str, Any] = {
            "execution_mode": raw.execution_mode,
            "provider": raw.provider,
            "model": raw.model,
            "prompt_version": raw.prompt_version,
            "prompt_sha256": raw.prompt_sha256,
            "agent_version": raw.agent_version,
            "inference_settings": raw.inference_settings,
            "evidence_isolation_boundary": raw.evidence_isolation_boundary,
            "timeout_enforcement_note": raw.timeout_enforcement_note,
            "provisional_contract": raw.provisional_contract,
        }
    elif isinstance(raw, Mapping):
        source = raw
    else:
        source = {}

    mode = str(source.get("execution_mode") or EXECUTION_MODE_OFFLINE_BASELINE)
    if mode not in ALLOWED_EXECUTION_MODES:
        raise ValueError(
            f"Invalid execution_mode {mode!r}; expected one of {sorted(ALLOWED_EXECUTION_MODES)}"
        )

    boundary = str(
        source.get("evidence_isolation_boundary") or ISOLATION_NONE_BASELINE
    )
    if boundary not in ALLOWED_ISOLATION_BOUNDARIES:
        boundary = ISOLATION_NONE_BASELINE

    is_real_ai = mode == EXECUTION_MODE_LIVE_PROVIDER
    timeout_note = _sanitize_optional_str(
        source.get("timeout_enforcement_note"), max_len=MAX_METADATA_NOTE_LEN
    )

    return {
        "execution_mode": mode,
        "is_real_ai_measurement": is_real_ai,
        "provider": sanitize_provider_identifier(source.get("provider")),
        "model": _sanitize_optional_str(source.get("model")),
        "prompt_version": _sanitize_optional_str(source.get("prompt_version")),
        "prompt_sha256": _sanitize_sha256(source.get("prompt_sha256")),
        "agent_version": _sanitize_optional_str(source.get("agent_version")),
        "inference_settings": sanitize_inference_settings(
            source.get("inference_settings")
        ),
        "evidence_isolation": {
            "boundary": boundary,
            "runtime_sandbox_verified": False,
            "note": _isolation_note(boundary),
        },
        "timeout_enforcement_note": timeout_note,
        "provisional_contract": bool(source.get("provisional_contract", False)),
    }


def extract_predictor_run_metadata(predictor: Any) -> dict[str, Any]:
    """Read optional ``run_metadata`` from *predictor* through the strict allowlist."""

    raw = getattr(predictor, "run_metadata", None)
    if callable(raw):
        raw = raw()
    if raw is None:
        return sanitize_run_metadata(None)
    return sanitize_run_metadata(raw)


def sanitize_dataset_identity(
    dataset_info: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Keep only non-path dataset identity fields (file name + LF SHA-256)."""

    if not isinstance(dataset_info, Mapping):
        return {
            "file_name": None,
            "sha256_lf_normalized": None,
        }
    raw_name = dataset_info.get("file_name")
    file_name = Path(str(raw_name)).name if isinstance(raw_name, str) and raw_name.strip() else None
    return {
        "file_name": _sanitize_optional_str(file_name),
        "sha256_lf_normalized": _sanitize_sha256(
            dataset_info.get("sha256_lf_normalized")
        ),
    }


@dataclass(frozen=True)
class LiveEvaluationApproval:
    """Explicit opt-in approval required before live evaluation on held_out/all.

    All three gates must hold for ``held_out`` or ``all`` live runs:
    1. Every case in the dataset is marked ``review_status == "reviewed"``.
    2. ``dataset_freeze_verified`` is True and ``approved_dataset_sha256``
       matches the dataset's LF-normalized SHA-256 digest.
    3. ``evaluation_config_approved`` is True (model, prompt version, and
       inference settings are frozen and approved).
    """

    dataset_freeze_verified: bool = False
    approved_dataset_sha256: str | None = None
    evaluation_config_approved: bool = False


def assert_live_evaluation_allowed(
    *,
    cases: Sequence[BenchmarkCase],
    split: str,
    execution_mode: str,
    dataset_sha256_lf: str | None = None,
    approval: LiveEvaluationApproval | None = None,
) -> None:
    """Fail closed if a live-provider run targets ``held_out`` or ``all`` prematurely."""

    if execution_mode != EXECUTION_MODE_LIVE_PROVIDER:
        return
    if split not in GUARDED_LIVE_SPLITS:
        return

    reasons: list[str] = []

    unreviewed = [
        c.case_id
        for c in cases
        if c.ground_truth.get("review_status") != "reviewed"
    ]
    if unreviewed:
        reasons.append(
            f"{len(unreviewed)} of {len(cases)} dataset case(s) are not marked 'reviewed'"
        )

    if approval is None:
        reasons.append(
            "no LiveEvaluationApproval was provided (dataset freeze and evaluation "
            "configuration approval are required)"
        )
    else:
        if not approval.dataset_freeze_verified:
            reasons.append("dataset_freeze_verified is False")
        expected_sha = _sanitize_sha256(approval.approved_dataset_sha256)
        actual_sha = _sanitize_sha256(dataset_sha256_lf)
        if expected_sha is None:
            reasons.append("approved_dataset_sha256 is missing or invalid")
        elif actual_sha is None:
            reasons.append("actual dataset LF-normalized SHA-256 was not provided")
        elif actual_sha != expected_sha:
            reasons.append(
                "dataset SHA-256 does not match approved_dataset_sha256"
            )
        if not approval.evaluation_config_approved:
            reasons.append("evaluation_config_approved is False")

    if reasons:
        raise LiveEvaluationGuardError(
            f"Live AI evaluation on split={split!r} is blocked until dataset review, "
            "verified freeze checksum, and evaluation configuration approval are "
            "complete: " + "; ".join(reasons) + "."
        )
