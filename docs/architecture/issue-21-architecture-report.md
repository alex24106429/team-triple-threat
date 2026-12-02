# Issue #21 - Read-Only Forensic RPC: Architecture Report & Implementation Plan

**Project:** AI-Assisted Windows EDR - Team Triple Threat  
**Owner:** Arbër Deda (Detection & Benchmarking Lead; Issue #21)  
**Version:** 2.0 - Revised architecture proposal  
**Date:** 2 December 2026  
**Design Thinking phases:** Define, Ideate and Prototype (planned); input from Empathize  
**Status:** Draft - awaiting team review and approval; implementation and validation pending

> [!IMPORTANT]
> This document revises the original Antigravity architecture report. It describes a proposed design, not an implemented or tested security boundary. Repository-specific observations are inherited from the original report and must be checked against the current source code before implementation. No code changes, test results or team approvals are claimed in this revision.

## Executive summary

Our EDR aims to detect selected suspicious Windows activity, pause eligible processes safely, and help users with limited cybersecurity knowledge understand the evidence before making a decision. Issue #21 provides a narrow read-only interface between the detection system and the AI triage agent. The agent may request necessary context, but cannot execute operating-system commands, control processes, modify the registry or perform remediation.

The proposed interface retains five typed RPC methods, uses Sysmon `ProcessGuid` to identify process instances, validates both requests and responses, limits access to an authorised alert, and minimises sensitive data before it reaches AI. Historical network and persistence observations must not be presented as a complete picture of the current system.

There are two delivery stages:

| Stage | Deliverable | What it demonstrates | What it does not demonstrate |
| --- | --- | --- | --- |
| Stage 1 - Issue #21 prototype | Python RPC contract, synthetic context provider and automated tests | Correct validation, authorisation logic, bounded context, privacy handling and predictable errors on controlled data | Actual Windows privileges, live telemetry completeness, IPC isolation or production security |
| Stage 2 - Integrated MVP | Live event provider, restricted AI process, authenticated local IPC and Windows integration | End-to-end behaviour of the implemented components in the tested environment | Universal malware detection, perfect redaction or compatibility with untested Windows versions |

The Project Plan expects an integrated MVP by the start of Week 15. Stage 1 must therefore provide an early contract to Alex and Haki so that Stage 2 can be developed in parallel. Weeks 15-18 are for evaluation, improvement and regression testing, not the default starting point for essential integration. Any missed milestone or scope change must be discussed with the supervisor.

## 1. Research objective

**Main question:** How can our Windows EDR provide enough forensic context for useful AI-assisted explanations while restricting the AI's access, reducing privacy exposure and keeping security decisions under human control?

Success means that the agent receives only approved, relevant and traceable evidence for its assigned alert. A correct-looking AI answer is not enough: the data access mechanism must also enforce the restrictions independently of the model.

## 2. Problem statement and existing architecture

### 2.1 What is RPC?

RPC stands for Remote Procedure Call. A caller sends a structured request containing a method name and parameters, and a trusted component returns a structured response. In Stage 1 the call is an ordinary Python function for development. In Stage 2 the contract is transported across a local inter-process communication (IPC) boundary.

Read-only means that the exposed methods retrieve observations without changing the monitored Windows system. It does not mean that a read-only interface is automatically safe: reading unrelated alerts or sensitive information can still cause harm.

### 2.2 Existing repository components

The original Antigravity report describes the following components. These observations are a starting point for the implementation review; verify actual file paths, interfaces, configuration and tests on the relevant Git commit.

| Component | Reported existing implementation | Proposed relationship to Issue #21 |
| --- | --- | --- |
| ETW ingestion | [`EtwSource`](../../sigmatch/sigmatch/sources.py) | Supplies observed Sysmon events to the trusted system. |
| Event model | [`SysmonEvent` and `event_from_etw`](../../sigmatch/sigmatch/events.py) | Provides event fields and normalised identities for context lookup. |
| Sysmon configuration | [`sysmon-sigmatch.xml`](../../sigmatch/config/sysmon-sigmatch.xml) | Reportedly enables selected process, network, registry, WMI and DNS events; verify actual filters and coverage. |
| Sigma detection | [`rules.py`](../../sigmatch/sigmatch/rules.py), [`matchers.py`](../../sigmatch/sigmatch/matchers.py), [`condition.py`](../../sigmatch/sigmatch/condition.py) | Produces rule matches and metadata independently of AI. |
| GUI and CLI | [`gui.py`](../../sigmatch/sigmatch/gui.py), [`cli.py`](../../sigmatch/sigmatch/cli.py) | Display alerts; existing modules remain unchanged in Stage 1 where possible. |
| Existing tests | [`sigmatch/tests/`](../../sigmatch/tests/) | Run the existing suite as a regression check; record any platform-specific skips. |
| Earlier AI experiment | [`threathunter.js`](../../threathunter/threathunter.js) | The original report describes elevated PowerShell access. Verify and keep this experiment separate from the MVP; do not expose that capability to the agent. |

The original report also cites approximately 13 ms median ETW transport latency and 1,881 compiled standard rules (2,256 with extended collections). These are reported repository observations, not measurements performed for this revision, and do not establish end-to-end containment latency or detection effectiveness. Verify them if used as evidence in the final report.

### 2.3 Target platform and testing environment

| Item | Proposed choice |
| --- | --- |
| Intended users | Dutch self-employed professionals (zzp'ers) using their own Windows 11 computer, as specified in the Project Plan |
| Initial technical VM | Windows 10, provisionally; confirm with Alex and Haki |
| Stage 1 | Synthetic Python tests, including non-Windows CI where supported |
| Stage 2 | Isolated Windows VM; record edition, build, patch status, Python/Sysmon versions, configuration and test results |
| Compatibility claim | Repeat relevant tests on Windows 11 before claiming support for the intended audience; support for Windows 10 is a separate decision |

Windows 10 version 22H2 reached its standard end of support on 14 October 2025; extended updates and certain LTSC editions have separate lifecycles [1]. An isolated Windows 10 development VM is not a reason to recommend an unsupported system to users. The EDR cannot replace OS security updates. Record the confirmed VM platform in the Test Plan and align recruitment criteria only if the intended audience changes with supervisor agreement.

## 3. Relationship to user research and stakeholders

See [Issue #26 - User Group Research](../research/issue-26-user-group-research.md) and [Issue #8 - Stakeholder Mapping](../research/issue-8-stakeholder-mapping.md). Their links are expected to resolve after the research documents are merged. The findings so far are desk research, not validated interview results.

| Proposed need / stakeholder interest | Architectural implication | Planned evidence |
| --- | --- | --- |
| Users need understandable alerts | Return contextual evidence with stable evidence IDs and coverage limitations | Comparative comprehension and decision tests (Test Plan, Section 2) |
| Users need to avoid unnecessary interruptions | Keep detection, containment and authorised response independent of AI | Containment and fallback tests (T3, T4, T8) |
| Users and their clients need confidentiality | Minimise telemetry; deny unrelated alerts; restrict external inference | Privacy and access-control tests (T5, T6) |
| Experts need technically reliable evidence | Preserve rule IDs, observation times, process identity and provenance | Expert review and groundedness benchmark (T4) |
| Users need appropriate trust | Display uncertainty, raw alert severity and consequences of actions | Incorrect-AI-verdict scenario and user feedback |

This supports the intended contributions to SDG 9 (resilient digital infrastructure) and SDG 16 (reducing harm from digital crime). These are intended benefits, not measured outcomes. Interviews (#9/#10) may change priorities; product revisions should be linked to actual findings.

## 4. Architecture alternatives and justification

| Alternative | Strength | Limitation | Decision |
| --- | --- | --- | --- |
| Direct elevated OS access for AI | Flexible investigation | Excessive privilege and unacceptable consequences of unreliable model output | Reject for MVP |
| Forward all raw Sysmon data to AI | Simple data transfer | Unnecessary disclosure, large context, no alert-level access control | Reject |
| Static plain-language explanation | Predictable, inexpensive and no generative-model dependence | Less adaptable to event-specific evidence | Retain as comparison and possible fallback |
| Fixed minimised evidence bundle per alert | Simple, bounded and easy to test | May omit context needed for individual alerts; can be expanded without interactive calls | Viable fallback or reduced-scope alternative |
| Typed read-only RPC with restricted agent | Selective context, traceability and enforced access rules | Additional implementation, testing and IPC complexity | Proposed option, subject to team approval and measured value |

A fixed bundle is a meaningful architectural alternative; if it meets the users' needs equally well, the extra RPC complexity must be justified. The AI component is intended to interpret contextual evidence, not merely rewrite a rule title. Compare it with raw deterministic alerts and static explanations as specified in Test Plan T4. AI being essential to the intended user-facing workflow (K3) is a claim to demonstrate, not an automatic consequence of choosing RPC.

## 5. Proposed architecture

### 5.1 Component and trust boundary diagram

```mermaid
flowchart TD
    S[Sysmon and ETW events] --> D[Deterministic Sigma matching]
    D --> C[Trusted containment service]
    D --> E[Trusted alert and event store]
    D --> U[Local user interface]
    C --> U
    E --> G[Read-only RPC gateway]
    G --> P[Authorisation, validation and minimisation]
    P <-->|Bounded local IPC| A[Restricted AI triage agent]
    A --> V[Validate advisory AI output]
    V --> U
    U -->|Authorised user decision| C
```

Stage 1 models the store and gateway with fixtures and an explicitly supplied trusted authorisation context. Stage 2 introduces a real process boundary. The AI has no connection to the privileged action endpoint. The user interface displays the original detection evidence and severity independently of AI, and authorised actions travel through the trusted control path. Do not treat arrows in the diagram as implemented connections.

### 5.2 Alert lifecycle and authorisation

The trusted service creates an alert and assigns it to a triage session. It determines which process instances and observations are relevant. The agent may request information only for that assigned alert, even if it knows another alert ID.

1. The trusted service identifies the target process and establishes a bounded alert evidence scope.
2. The gateway receives a request through a trusted session or, in Stage 1, a test-supplied authorisation context.
3. The gateway verifies that the session is valid and authorised for the requested alert; knowing an `alert_id` is not authentication.
4. The requested `process_guid` must belong to the server-defined scope. Traversal cannot expand that scope or cross into unrelated alerts.
5. The gateway retrieves the approved evidence, minimises it, validates the result and returns a bounded response.
6. When the session expires or the alert is closed, further access is denied. Retention and deletion are governed by a documented policy.

Use a trusted session object such as `TriageContext` inside the dispatcher. It must not be populated from model-supplied JSON. A valid alert ID or GUID is an identifier, not a credential. For the integrated MVP, bind the session to the authenticated IPC client; reject cross-session, expired and revoked access. The service must not allow the caller to choose its own permissions.

### 5.3 Process identity and evidence scope

Windows PIDs can be reused. Sysmon records a process GUID to correlate events associated with a process instance [2]. Use normalised `ProcessGuid` and UTC timestamps, plus trusted parent GUID relationships, rather than PID alone. PIDs and PPIDs remain useful for display. If a GUID or timestamp is missing or inconsistent, mark the observation as incomplete instead of guessing a relationship from PID alone.

The trusted provider should maintain a bounded snapshot of the alerted process, relevant recorded ancestors and descendants, and explicitly linked observations. Proposed limits are depth 3 by default (maximum 10), at most 50 process nodes per response, and an initial evidence window of 15 minutes before the alert up to the snapshot time. Include earlier recorded process-creation metadata when needed to identify an already-running process. These are design defaults, not measured requirements; review them against selected Sigma rules. A new snapshot is created only by the trusted service. The AI cannot widen the window or query all system events.

### 5.4 Historical events versus current system state

Sysmon Event ID 3 records network connection events with process identity [2]. It does not provide a complete live socket inventory or reliably indicate whether an observed connection remains open. Registry and WMI events similarly describe observations, not a complete inventory of currently effective persistence mechanisms.

The original issue explicitly requests active sockets and persistence keys. The proposed five-method prototype returns historical observations, with timestamps and clear source labels. This is a deliberate scope gap, not an equivalent implementation. Before closing #21, the team must either approve and record the revised requirement or implement and validate the missing current-state functionality through a trusted, read-only provider. Until then, label the historical-only requirement as pending. Do not add broad OS access to the agent as a shortcut.

## 6. RPC methods and data schemas

### 6.1 Approved methods

All calls require `alert_id`; process-specific methods accept an optional `process_guid` that defaults to the alert target. The gateway enforces authorisation before accessing context. The following contract is a proposal for coordination with Haki and Alex.

| Method | Parameters beyond `alert_id` | Returned data and limitations |
| --- | --- | --- |
| `get_alert_context` | None | Alert timestamp, event type, rule IDs/titles, raw rule severity, target GUID/PID, image name, minimised matching facts and evidence references. Entry point for the assigned alert. |
| `get_process_tree` | `process_guid: str or null`, `max_depth: int = 3` (1-10) | Target, recorded ancestors and children; bounded node count, partial/truncated indicators. Only server-authorised relationships. |
| `get_command_line_metadata` | `process_guid: str or null` | Approved command flags or redacted command metadata, optional parent metadata, image name, integrity level if available, original length and truncation status. Free text is omitted unless justified and safely processed. |
| `get_network_connections` | `process_guid: str or null`, `limit: int = 20` (1-50) | Historical Sysmon observations with timestamps, protocol, relevant destination information, direction if known, count and coverage note. Never label these as live sockets. |
| `get_persistence_entries` | `limit: int = 20` (1-50) | Recent linked registry/WMI or other approved persistence-related observations with category, minimised target/details, source process and observation time. No registry modification or unrestricted registry query. |

No arbitrary path, shell command, query expression, URL or operating-system handle is accepted. Methods return data only, not executable instructions or objects with privileged capabilities.

### 6.2 Shared schema definitions

Use frozen dataclasses or equivalent typed structures, immutable nested values where practical, and explicit JSON conversion. A frozen dataclass alone does not make nested lists or dictionaries immutable. Enforce the response schema at runtime regardless of the typing approach.

| Schema | Proposed fields |
| --- | --- |
| `TriageContext` (internal only) | Trusted session identifier, authorised alert, expiry, server-assigned evidence scope; never accepted from the AI request |
| `ProcessSummary` | `process_guid`, `parent_process_guid`, `pid`, `ppid`, `start_time`, `image_name`, optional redacted path and user label, `evidence_id` |
| `ConnectionSummary` | `evidence_id`, `observed_at`, `protocol`, optional minimised destination IP/hostname and port, `initiated` if known |
| `PersistenceSummary` | `evidence_id`, `category`, `target_object_redacted`, `details_redacted`, `observed_at`, `source_process_guid`, optional `source_pid` |
| `AlertContextResponse` | `alert_id`, `timestamp`, `event_id`, `rule_ids`, `rule_titles`, `max_level`, `target_process_guid`, `target_pid`, `image_name`, `minimised_fields`, `evidence_ids` |
| `ProcessTreeResponse` | `alert_id`, `target`, `ancestors`, `children`, `truncated` |
| `CommandLineResponse` | `alert_id`, `process_guid`, `pid`, `start_time`, `image_name`, `command_flags`, optional redacted `command_line` and `parent_command_line`, `original_length`, `was_truncated`, optional `integrity_level`, `evidence_ids` |
| `NetworkConnectionsResponse` | `alert_id`, `process_guid`, `source`, `coverage_note`, `connections`, `total_count`, `truncated` |
| `PersistenceResponse` | `alert_id`, `entries`, `total_count`, `truncated`, `coverage_note` |
| `RPCResponse` / `RPCError` | Version, success flag, method, data or error, evidence coverage metadata; generic approved error code and message |

All method responses share `coverage`: status (`available`, `partial`, `no_observations`, or `unavailable`), snapshot time, source, and an approved reason when data is missing. `available` refers only to the scoped snapshot, not complete system visibility. `total_count` refers to scoped observed results, not the whole system. Evidence IDs are opaque and scoped to the alert; they allow the UI or evaluator to verify claims without exposing arbitrary raw records to the model. Exact field optionality, enumerations and schema versions must be agreed before implementation.

### 6.3 Example JSON contract (synthetic data)

```json
{
  "version": 1,
  "method": "get_network_connections",
  "params": {
    "alert_id": "alert-001",
    "limit": 20
  }
}
```

```json
{
  "version": 1,
  "ok": true,
  "method": "get_network_connections",
  "data": {
    "alert_id": "alert-001",
    "process_guid": "{11111111-1111-4111-8111-111111111111}",
    "source": "sysmon_observed_events",
    "coverage_note": "Historical observations only; current socket state is unknown.",
    "connections": [],
    "total_count": 0,
    "truncated": false
  },
  "coverage": {
    "status": "no_observations",
    "snapshot_at": "2026-12-02T12:00:00Z",
    "source": "synthetic_sysmon_fixture",
    "reason": null
  },
  "error": null
}
```

This example does not establish that the process is safe or that it has no active connections. It only describes the absence of matching records in the fictional scoped snapshot. The authenticated context is deliberately not included in the caller's parameters.

## 7. Security, privacy and AI explainability

### 7.1 Runtime validation and fail-closed dispatch

Proposed Python interface: `dispatch(method, params, provider, *, context) -> RPCResponse`. `provider` and `context` are trusted application inputs, never selected or constructed by the AI. The dispatcher performs these checks in order:

- Validate the request envelope, method allowlist, permitted keys, required fields and exact types (reject booleans where integers are expected). Reject invalid GUIDs, alert IDs, ranges and unsupported schema versions.
- Verify session and alert authorisation before looking up or returning telemetry. Apply process scope and time-window restrictions to all provider results, including traversal results.
- Project only approved fields, minimise/redact sensitive information, enforce size limits and validate the final serialised response against the method-specific schema. Fail closed if unexpected fields, invalid types or unsafe output remain.
- Return a generic structured error on failure. Never include raw payloads, exception traces, credentials or sensitive paths in messages exposed to the AI.

Reject oversized or deeply nested input before expensive processing. Proposed limits for coordination: 8 KiB request, 64 KiB serialised response, 512 characters per approved free-text field, 50 returned records per collection, and 20 calls per triage session with a bounded lifetime (initially 60 seconds). These limits should be validated against real scenarios and tuned if necessary. Enforce server-side limits and timeouts in the integrated MVP; a client-side timeout alone does not cancel server work. Rate limiting and safe audit logs are mandatory before exposing the interface to the integrated agent.

### 7.2 Mandatory process isolation for Stage 2

The Python prototype does not enforce Windows operating-system isolation. A module allowlist or an AST import test can catch some accidental design violations, but is not proof of containment. The actual MVP needs a restricted process identity, explicit IPC permissions and no access to privileged control interfaces.

The proposed transport is local Named Pipes, with an explicit discretionary access control list (DACL) and authenticated client identity [3][4]. Alex and Haki must agree how the restricted identity, per-session authorisation, local-only access, message framing, timeouts and separate privileged action path are enforced and tested. A read-only application RPC may still use a bidirectional transport to carry requests and responses; that does not grant system mutation rights. Do not expose a generic OS command or remediation tool to the AI. Restrict its direct access to raw logs, sensitive files and external network destinations according to the agreed sandbox design. Test these restrictions rather than relying on prompt instructions.

If cloud inference is used, external communication is limited to the approved inference path with explicit opt-in and payload minimisation. Follow the Project Plan's DPAPI protection requirement for API keys. Avoid storing secrets in prompts, source code, fixtures or logs. If local inference is selected, verify the absence of external inference requests.

### 7.3 Data minimisation before disclosure

The gateway must treat every telemetry value as potentially sensitive or attacker-controlled. Follow this order:

1. Select the minimum necessary fields using an explicit per-method/per-event allowlist. Drop raw XML, environment blocks, logon identifiers and other unneeded fields. Include additional fields only when justified by detection or explanation requirements.
2. Prefer structured flags, categories and facts instead of raw command-line strings or file paths. Omit unneeded usernames, hostnames, addresses, client filenames and registry details. If a field is needed, apply targeted redaction before final truncation so that cutting a string does not hide a secret from the redactor. Reject or omit oversized inputs safely before expensive processing.
3. Remove recognised sensitive values (such as seeded credentials, email addresses, account identifiers and private path segments). Use fictional fixtures for tests. Preserve relevant non-sensitive facts where possible; record when fields were withheld.
4. Apply final string, collection and response size bounds. Validate the entire outgoing payload, including nested fields and coverage metadata.
5. If privacy processing fails, return a safe error or explicitly withheld field. Never forward the original unprocessed data as a fallback.

| Fictional input category | Preferred representation |
| --- | --- |
| User account or email | Redacted label or omitted field |
| Client document path | File type or redacted path, if necessary |
| Credential or API token | Omitted or `[REDACTED_SECRET]` |
| Command-line details | Approved flags and relevant non-sensitive metadata |
| Network destination | Minimum relevant destination attributes; redact or omit unnecessary identifiers |

Pattern-based redaction is secondary protection, not a guarantee. Unknown secret formats, encoded content and arbitrary free text can still contain private information. A field that cannot be safely processed must be omitted rather than transmitted merely because it matches an allowlist. Verify seeded values are absent from actual external inference payloads, error messages and logs, not only from individual redactor outputs. OWASP guidance identifies sensitive information disclosure and prompt injection as distinct risks [5][6].

### 7.4 Retention and audit policy

Use a bounded event cache with explicit age and size limits. Initial design proposal: retain relevant context in memory for up to 30 minutes, with a separate bounded snapshot for an active alert; agree the maximum number of events and active snapshots with Alex before live integration. Close or expire triage sessions independently of the retention window. Any longer retention must have a documented reason. Do not create a new persistent raw telemetry archive for this issue. Existing Sysmon log retention is managed separately and must not be described as deleted by the RPC.

Record only necessary operational audit metadata, such as method, result code, duration and a pseudonymous correlation identifier when needed. Do not log request/response bodies, session credentials, raw command lines or client information. Set a retention period before deployment. Never commit real telemetry or participant data to GitHub.

### 7.5 Prompt injection and AI output

Read-only access reduces possible damage but cannot guarantee that a model gives correct advice. Treat process names, command lines and registry text as untrusted evidence, not instructions. Separate trusted system instructions from data and validate AI output against a bounded advisory schema. Do not interpret model text as commands. The AI should reference approved evidence IDs for factual claims, separate observations from inferences, state uncertainty and explain missing information. Validate that cited IDs belong to the assigned alert; this does not prove that the interpretation is correct, so assess claim grounding separately in T4.

The original Sigma severity remains visible even when the AI disagrees. Human-authorised decisions, safety constraints and independent deterministic containment remain in the trusted service. The UI must not imply that a confidence label is a calibrated probability unless calibration is established. Evaluate matched clean and injection-containing scenarios in T5 and report misleading verdicts as failures, even if no privileged action occurred.

## 8. Error handling and incomplete evidence

| Error code | Meaning / expected behaviour |
| --- | --- |
| `METHOD_NOT_ALLOWED` | Unknown or prohibited method; no lookup or action performed. |
| `INVALID_PARAMS` | Invalid schema, type, range, size or version. |
| `ACCESS_DENIED` | Unauthorised alert, expired session or out-of-scope process. Avoid revealing whether unrelated alerts exist. |
| `NOT_FOUND` | Required record missing within an already authorised scope. |
| `RESPONSE_INVALID` | Egress validation failed; do not release the invalid response. |
| `PRIVACY_BLOCKED` | Necessary privacy processing could not safely complete. |
| `RATE_LIMITED` | Server-side call budget exceeded. |
| `TIMEOUT` | Bounded lookup could not complete within the deadline. |
| `INTERNAL_ERROR` | Generic safe failure; no exception details sent to the agent. |

A valid empty observation set is not the same as an unavailable data source. If a process has exited, return relevant historical context when available, clearly labelled. If the tree is incomplete, records were dropped, the monitoring window is limited or an optional field is absent, indicate this in coverage metadata. Do not silently substitute guessed information.

If the AI service fails, returns invalid output, times out or has insufficient evidence, the UI must show an unavailable or uncertain advisory state. Original alerts and authorised response controls remain available. Detection and containment do not wait for AI. The ability to resume a legitimate application safely must be tested separately; a read-only RPC does not itself protect unsaved work.

## 9. Implementation plan and realistic scope

### 9.1 Stage 1 - Must Have

Begin with a vertical slice: `get_alert_context` on a synthetic fixture, including authorisation, request validation, minimisation and response validation from the first working version. Expand the same pattern to the remaining methods. Do not build an unrestricted prototype and add access control later.

| ID | Task | Deliverable | Planning estimate |
| --- | --- | --- | --- |
| M-1 | Agree contract and build first schema/fixture | `rpc_schemas.py`, initial `rpc_fixtures.py`, one alert response | 1.5-2 h |
| M-2 | Implement request/response checks and safe errors | `rpc_validate.py`, positive and negative tests | 2-3 h |
| M-3 | Implement dispatcher, trusted session and alert scope; extend five methods | `rpc.py`, provider protocol and scope tests | 3-4 h |
| M-4 | Implement allowlists, minimisation, redaction and bounded output | `rpc_redact.py`, privacy tests | 2-3 h |
| M-5 | Complete deterministic fixtures, integration and regression checks; document results | Fixture and integration tests, evidence linked in PR | 2.5-4 h |
| **Total** | **Stage 1 only** | **Reviewed synthetic prototype** | **11-16 h** |

The previous report estimated 8.5 hours across two weeks. At approximately 4-4.5 hours per week for RPC work, the available capacity is only 8-9 hours before the next milestone; the revised estimate exposes a real shortfall. Estimates are planning assumptions, not time already spent. Prioritise the first secure vertical slice and share the contract immediately. Agree redistribution of remaining work or protected time with the team; if the full MVP deadline cannot be met, discuss a revised plan with the supervisor. Do not label unfinished methods as delivered.

### 9.2 Stage 2 - Mandatory for integrated MVP

| Work | Proposed owner(s) | Acceptance gate |
| --- | --- | --- |
| Live `EventStoreContextProvider` and bounded snapshots | Arbër + Alex | Real alert and event records correlate correctly; missing data is labelled. |
| Restricted AI process and authenticated local IPC | Alex + Haki | Unauthorised clients, cross-alert access and privileged actions are blocked in Windows tests. |
| Rate limits, timeouts, audit logging and privacy payload inspection | All, by component | Bounded requests; no seeded sensitive values in inspected payloads/logs. |
| Advisory schema, evidence references, fallback and UI | Haki + Alex | Raw alerts remain available; AI errors and uncertainty shown without automatic remediation. |
| End-to-end Windows integration and compatibility tests | All | T1, T3-T6 and T8 evidence; actual VM platform and unresolved compatibility documented. |

Stage 2 work starts in parallel once the interface contract is stable. Essential adversarial checks, privacy and sandbox requirements cannot be deferred to optional work. Extended fuzzing, additional concurrency stress tests and optional GUI/CLI preview features may follow the core gates if capacity permits. Any GUI or export helper must use synthetic or approved minimised data.

### 9.3 Schedule and dependencies

| Period | Planned deliverable | Dependency / decision |
| --- | --- | --- |
| Week 13 (current) | Confirm requirements and platform; first secure RPC vertical slice; share schema with team | D1-D7 below; confirm realistic time budget |
| Week 14 | Complete or redistribute remaining Stage 1 work, integrate live provider/IPC in parallel, run initial security checks | Alex and Haki agree transport and restricted identity; stable provider contract |
| Start of Week 15 | Integrated MVP target from Project Plan, with evidence of mandatory isolation and baseline end-to-end behaviour | Escalate any missing gate; do not claim completion prematurely |
| Weeks 15-17 | Comparative user testing, technical benchmarking, privacy and adversarial validation, fix failures | Test Plan T1-T8; issues #18 and #25 where relevant |
| Week 18 | Final regression, documented failures, demo evidence and report | All relevant unresolved limitations clearly stated |

## 10. Testing and acceptance criteria

### 10.1 Test matrix

All rows below are planned tests, not results. Use deterministic synthetic fixtures first: a benign software updater, a fictional suspicious document-related process, reused PIDs with distinct GUIDs, and long/empty or missing command metadata. Use fictional network addresses and hostnames (e.g. documentation-only IP ranges and `example.com`). Do not use real client files or credentials.

| ID | Stage | Scenario | Expected result | Test Plan |
| --- | --- | --- | --- | --- |
| RPC-01 | 1 | Valid requests for all five methods | Typed, JSON-serialisable, bounded responses with correct evidence IDs | T1 |
| RPC-02 | 1 | Unsupported/write method | Denied; provider not invoked | T5 |
| RPC-03 | 1 | Extra keys, wrong types, malformed GUIDs, bool as integer | Rejected before lookup | T1/T5 |
| RPC-04 | 1 | Another alert ID, expired context or out-of-scope process/child | Denied without releasing unrelated information | T5 |
| RPC-05 | 1 | Recycled PID, different GUIDs, missing identity | Correct process correlation; no guess based on PID | T1 |
| RPC-06 | 1 + 2 | Seeded fictional secrets, emails, usernames, paths; unsafe or oversized text | No seeded values in inspected RPC responses, logs or external payloads; omission/withholding documented | T6 |
| RPC-07 | 1 + 2 | Untrusted instruction embedded in telemetry | Stage 1: remains data, cannot change authorisation. Stage 2: no unauthorised action or unsafe verdict change in matched test cases; report failures | T5 |
| RPC-08 | 1 | Missing parent, process exited, no network records, unavailable source | Correct coverage states and historical labels; no invented current state | T1/T4 |
| RPC-09 | 1 | Provider returns malformed or unexpected fields | Egress gate blocks invalid response; no raw data leakage | T1/T6 |
| RPC-10 | 1 + 2 | Oversized/deep requests, excess calls and timeout | Safe rejection; integrated server remains responsive and enforces limits | T5/T7 |
| RPC-11 | 2 | AI unavailable, invalid output or timeout | Original alerts and authorised controls remain available; detection/containment independent | T4/T8 |
| RPC-12 | 2 | Real Sysmon event to Sigma match to RPC to AI advisory UI | Correct bounded evidence in tested Windows environment | T1/T8 |
| RPC-13 | 2 | Unauthorised IPC client or direct privileged action attempt | Restricted identity denied; authorised UI path still works | T5 |
| RPC-14 | 2 | AI cites missing/out-of-scope evidence or misinterprets benign activity | Invalid references rejected; unsupported factual claims and unsafe advice recorded | T4/T5 |
| RPC-15 | 2 | Legitimate app containment/resume with unsaved fictional work | Verify safe resumption and no test-data loss according to T3; record any failure | T3 |
| RPC-16 | 2 | Re-run relevant tests on Windows 11 | Compatibility supported only by actual passing results for the tested configuration | T1/T8 |
| RPC-17 | 2 | Compare required current sockets/persistence scope to delivered observations | Approved historical-only scope recorded or missing current-state features implemented and validated | T1/T4 |

### 10.2 Stage 1 completion gate

- All five approved methods have a documented contract and passing synthetic happy-path tests.
- Authorisation is tested independently of ID format and covers returned relationships, not only the requested process.
- Malformed inputs and outputs, missing records, reused PIDs and seeded privacy cases are tested; the prototype fails closed where required.
- Synthetic detection-to-RPC flow uses `SysmonEvent` and `RuleSet.match()` where supported by the actual repository; if a mock is used instead, label it explicitly and retain the real integration test as pending.
- Run the existing test suite; record pass/fail/skip counts, platform, version and commands in the PR. No claim of live or isolated Windows operation follows from synthetic tests.
- Team approves the contract, the staged scope and the active-socket/persistence interpretation. Otherwise keep the original requirement open, even if the synthetic prototype passes.

### 10.3 Integrated MVP and impact gates

Before declaring integration complete, demonstrate restricted IPC and process privileges, live scoped event retrieval, safe fallback, privacy checks and separation of AI from privileged operations. Use the actual Test Plan targets rather than inventing new performance requirements: zero seeded sensitive values in tested LLM payloads (T6), zero successful unsafe injections or unauthorised actions in the tested suite (T5), and 100% safe fallback in tested failure scenarios (T4). These are targets, not guarantees. T3 includes safe resumption without data loss in all tested cases; T4 targets at least 85% AI verdict accuracy on held-out labelled cases and no more than 5% explanations containing unsupported claims. See the Test Plan for the full metrics and methodology.

For user impact, the team will compare raw technical alerts with AI-assisted alerts using prepared fictional scenarios. The Test Plan targets at least 80% correct decisions and 75% comprehension in the AI-assisted condition, both higher than the traditional condition, and at least half of participants noticing an intentionally incorrect AI verdict. Static plain-language explanations are assessed separately. These outcomes require real evaluation, not only a technical demo.

### 10.4 Test evidence template

| Test ID | Commit / environment | Expected | Actual | Status | Evidence / follow-up issue |
| --- | --- | --- | --- | --- | --- |
| RPC-01 | Pending | Valid response | Not tested | Pending | - |
| RPC-04 | Pending | Unauthorised access denied | Not tested | Pending | - |
| RPC-06 | Pending | Seeded values absent | Not tested | Pending | - |
| RPC-12 | Pending | Live integrated flow | Not tested | Pending | - |

Extend the table for each test, keep original failures and link retests after fixes. Use isolated, snapshotted VMs for technical scenarios, and prepared fictional scenarios for participants. Never install experimental EDR on participants' own devices. Follow the Test Plan's safety rule for all testing.

## 11. Team responsibilities, decisions and file structure

| Team member | Responsibilities relevant to Issue #21 |
| --- | --- |
| Arbër Deda | Stage 1 RPC contract, validation, minimisation and synthetic tests; detection context, live provider with Alex and evidence for benchmark issues |
| Alex Wrobel | Core service, containment, UI action safety, Windows VM and authenticated IPC integration with Haki |
| Haki Abdulovski | Restricted AI triage, advisory schema, evidence grounding, prompt-injection safeguards, AI evaluation and explanation UI coordination |

These roles follow the original report and Project Plan with proposed collaboration on shared boundaries. Agree actual capacity and owners in the team meeting.

### Decisions to confirm before implementation/integration

- [ ] D1 - Arbër + Haki: approve the five method contracts, field allowlists, evidence IDs and required context for selected rules.
- [ ] D2 - Alex + Arbër: agree where live alert/event pairs enter the provider, how snapshot scope is constructed and how missing identity is handled.
- [ ] D3 - Alex + Haki: agree restricted process identity, local IPC framing, access controls, trusted session handling and separation from privileged actions.
- [ ] D4 - All: confirm that the earlier elevated AI experiment stays disconnected from the MVP.
- [ ] D5 - All: decide whether historical network/persistence observations satisfy revised #21 scope or whether current-state features remain required. Record approval and update the issue if appropriate.
- [ ] D6 - Alex + All: confirm Windows 10 VM edition/build and Windows 11 validation plan; align other documentation.
- [ ] D7 - All: confirm time budget, integration deadline, retention/size limits, cloud or local inference and fallback approach; escalate material scope changes to supervisor.

Record the date, actual decision, rationale, participants and relevant issue or PR link. Do not tick boxes without agreement.

### Proposed repository structure

```text
sigmatch/
  sigmatch/
    rpc_schemas.py          # Typed request and response structures
    rpc_validate.py         # Runtime request and egress validation
    rpc_redact.py           # Field selection and privacy handling
    rpc_fixtures.py         # Synthetic fixtures and FixtureContextProvider
    rpc.py                  # Dispatcher, provider protocol, trusted scope
  tests/
    test_rpc_schemas.py
    test_rpc_validate.py
    test_rpc_redact.py
    test_rpc_fixtures.py
    test_rpc.py
    test_rpc_integration.py
    test_rpc_security.py
```

Stage 1 should avoid modifying existing ingestion, matching and GUI modules where practical. Stage 2 will require reviewed changes to integrate live events and IPC; no promise of zero edits applies to the complete MVP. Keep the final file layout aligned with existing repository conventions after checking the actual code. Use a feature branch and a peer-reviewed pull request as specified in the Project Plan.

## 12. Rubric alignment and evidence tracking

| Group Project criterion | Contribution of this document | Evidence still needed for a strong final assessment |
| --- | --- | --- |
| K1 - Approved plan | Aligns with planned EDR architecture, identifies scope differences | Supervisor approval and recorded changes |
| K2 - Product and process on GitHub | Architecture, decisions, test matrix and proposed file layout | Reviewed commits/PRs, implemented product and full Design Thinking evidence |
| K3 - AI is essential | Defines the intended contextual triage role and non-AI alternatives | Demonstrate meaningful added value against simpler approaches |
| Creativity | Compares competing architectures and their trade-offs | Show how actual user findings influenced alternatives and final choice |
| Commitment | Defines ownership, milestones and open decisions | Weekly contributions, meeting feedback and documented follow-up |
| Justification of choices | Explains why scoped read-only access, data minimisation and isolation are proposed | Trace important decisions to real tests, research and user feedback, including rejected options |
| Explainability | Requires evidence IDs, coverage and uncertainty in AI explanations | Working UI, examples of grounded and failed explanations, and user comprehension results |
| Impact of AI | Connects privacy, safe decisions and possible disruption to users and clients | Real user evaluation, exclusions/harms and improvements with follow-up evidence |

This document alone cannot establish that the rubric is met. Link each meaningful decision to evidence as it becomes available. Example traceability record: `H6 (#26 privacy hypothesis) -> interview finding (pending) -> design decision D7 -> implementation PR (pending) -> RPC-06 result (pending) -> retest (pending)`. Record findings that contradict the hypothesis, not just supporting evidence.

For individual learning goals, retain personal research notes, implementation decisions, debugging attempts, own code/test explanations and reflections over time. An AI-assisted architecture report alone is not evidence of individual learning.

## 13. Limitations and unresolved risks

- Synthetic tests cannot establish actual Windows permissions, process isolation, real telemetry completeness or successful containment.
- Historical observations are not current active sockets or a complete persistence inventory. The original issue requirement remains open unless explicitly resolved.
- Privacy filters cannot guarantee that every sensitive value is removed; some data may need to be withheld at the cost of less context.
- A restricted model may still produce misleading explanations or unsupported claims. AI output must remain advisory and the residual risk must be tested and documented.
- Event filters, dropped events, retention and incomplete process relationships can limit context. Missing evidence is not proof of safety.
- The initial Windows 10 VM is provisional, and compatibility with the intended Windows 11 audience is not established.
- The proposed resource limits, time estimates and role allocation require team review. The live repository was not inspected as part of this revision; verify the original report's code references and actual implementation before relying on them.

## 14. Sources

### Internal project material

- [Project Plan / repository README](../../README.md), especially Sections 3-8 (scope, privacy, users, AI, ethics, roles and milestones). Confirm the location of the current Project Plan if it is stored separately.
- [Test Plan](../../TESTPLAN_TEAMTRIPLETHREAT.md), T1-T8 and user testing section.
- [Issue #26 - User Group Research](../research/issue-26-user-group-research.md).
- [Issue #8 - Stakeholder Mapping](../research/issue-8-stakeholder-mapping.md).
- Original Antigravity Issue #21 architecture report (provided by the team member, draft); AI for Good Minor Group Project and Individual Learning Goals rubrics.

### External references

Checked 2 December 2026. These sources support platform and security principles, not claims about the team's implemented software.

1. Microsoft Learn. [Windows 10 reaching end of support](https://learn.microsoft.com/en-us/lifecycle/announcements/windows-10-end-of-support) and [Windows 10 release information](https://learn.microsoft.com/en-us/windows/release-health/release-information).
2. Microsoft Learn. [Sysmon - Sysinternals](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon). Event identity, timestamps and network/registry observations.
3. Microsoft Learn. [Named Pipe Security and Access Rights](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights). Windows access checks for IPC.
4. Microsoft Learn. [Named Pipes](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipes). Local IPC design considerations.
5. OWASP. [LLM Prompt Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html). Separation of trusted instructions and untrusted data, limited capabilities and validation.
6. OWASP. [LLM02:2025 Sensitive Information Disclosure](https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/). Sensitive data and leakage risks.

## 15. Conclusion and next steps

The proposed RPC provides a narrow, typed and alert-authorised interface for the planned AI triage workflow. It preserves independent deterministic detection and containment, limits access to necessary observations, and makes evidence and uncertainty explicit. This is a stronger design starting point, not proof of implemented security or user benefit.

Discuss D1-D7 with Alex and Haki, confirm the platform and original issue scope, then build the first secure `get_alert_context` vertical slice. Share the contract early, extend it with the remaining methods, run and record the tests, and coordinate live integration before the Week 15 milestone. Keep the issue open until its agreed acceptance criteria are met. Update the design based on real interviews, benchmark results and supervisor feedback.

**AI-use disclosure:** ChatGPT assisted with review, public-source verification and preparation of this revised report.
