# sigmatch

`sigmatch` matches [SigmaHQ](https://github.com/SigmaHQ/sigma) rules against
Microsoft Sysmon events in real time.  It consumes the Sysmon ETW provider
(`Microsoft-Windows-Sysmon`) through its own real-time trace session, decodes
each event with TDH, and evaluates the applicable Sigma detections locally.

The project is split into two independent halves:

* **`sigmatch/`** - the headless rule engine and Windows service.  It owns the
  only ETW session and the only compiled `RuleSet` on the machine.  It has no
  PyQt6 dependency.
* **`sigmatch_gui/`** - a standalone PyQt6 desktop UI.  It has no PyYAML,
  pyetwkit or rule-engine dependency; it only speaks newline-delimited JSON to
  the service over a secured Windows named pipe.

## Features

* Live Sysmon ETW consumption with ~10-25 ms reaction time.
* Loads `sigma/rules` (and optionally the emerging-threats, threat-hunting,
  compliance and DFIR collections).
* Maps Sigma Windows logsource categories to Sysmon event IDs.
* Implements the Sigma condition language used by SigmaHQ:
  `and`, `or`, `not`, parentheses, `1 of ...`, `any of ...`, `all of ...`,
  `them`, and wildcard selection patterns.
* Implements Sigma value modifiers used by the Windows rules: `contains`,
  `startswith`, `endswith`, `all`, `re`, `i`, `cased`, `windash`, `cidr`,
  `base64`, `base64offset`, `fieldref`, `exists`, `lt`/`lte`/`gt`/`gte`,
  `utf16*`, and `expand`.
* Case-insensitive string matching by default; Sigma `*`/`?` wildcards and
  backslash escaping.
* ETW events are normalised to the EventLog XML field form
  (`GrantedAccess`/`LogonId` as `0x...` hex, braced GUIDs) so Sigma rules see
  the values they expect.
* Durable alert sinks: JSONL file and the Windows Application event log.
* A secured local named-pipe IPC stream for the desktop UI.  Events are
  serialised **only while a GUI is connected**, and a bounded queue drops old
  unmatched events first so a hung GUI can never stall ETW ingestion.
* Strictly elevated, admin-only GUI startup; the service verifies the GUI
  process token, image path and (optionally) Authenticode signature.

## Requirements

* Windows 10/11 or Windows Server.
* Python 3.9+ (tested with Python 3.13/3.14).
* `PyYAML` for the service/rule engine.
* `pyetwkit` for live ETW (`pip install pyetwkit`; prebuilt wheels exist for
  64-bit CPython 3.10-3.14).
* `pywin32` for `sigmatch service ...` and the Windows event log sink.
* `PyQt6` for the desktop UI.

`sigmatch` no longer downloads or installs Sysmon at runtime.  Install Sysmon
from Sysinternals and start its service (`Sysmon64` or `Sysmon`) first; see
`config/sysmon-sigmatch.xml` for a test-friendly configuration.  Set
`SIGMATCH_SYSMON_CONFIG` to use a different configuration file, or
`SIGMATCH_SYSMON_PATH` to point at an existing `Sysmon64.exe`/`Sysmon.exe`.

```powershell
python -m pip install -r requirements.txt
# or install the package with the extras you need
python -m pip install -e ".[service,gui,etw]"
```

Reading the Sysmon channel and creating an ETW trace normally requires an
elevated shell.  Sysmon must be configured to log the event types you want to
match.

## Architecture

```text
sigmatch/
  cli.py             validate, run (foreground), service ...
  config.py          ServiceConfig, paths, pipe/GUI policy
  events.py          SysmonEvent + ETW normalisation
  matchers.py        Sigma value/field/keyword matchers
  condition.py       Sigma condition AST
  rules.py           Rule, RuleSet, load_rules, expand_rule_paths
  sources.py         EventSource protocol + EtwSource
  sinks.py           AlertSink, JsonlSink, EventLogSink, formatting
  ipc.py             secured named-pipe server + bounded broadcaster
  monitor.py         single source -> ruleset -> sinks + IPC loop
  windows_service.py SigmatchService + SCM management

sigmatch_gui/
  app.py             strict elevation + QApplication startup
  client.py          named-pipe client (reconnect, retry, server check)
  models.py          IPC DTOs, EventTableModel, EventFilterProxyModel
  render.py          EVENT_NAMES, event_summary, render_event_xml
  window.py          MainWindow, Banner, details, tray notifications
  assets/            icon.ico, icon.png
```

The service is the only process that reads ETW and compiles Sigma rules.  The
GUI can be closed and reopened without affecting monitoring or durable alerts.

## Desktop UI

The UI connects to the running service and shows every live Sysmon event plus
the Sigma rules it matched.  It supports an "Only events with Sigma matches"
filter, event fields, matched-rule details, reconstructed raw XML, status
totals, loading progress, error banners with **Retry**, and high/critical tray
notifications.

```powershell
python sigmatch_gui.py
# or, after an editable install:
sigmatch-gui
```

The GUI always requests administrator rights through User Account Control.  It
never displays the window or connects to the pipe unelevated; there is no
`--no-elevate` escape hatch.  If UAC is cancelled, it exits.

The installed service runs as `NT AUTHORITY\SYSTEM`; the GUI verifies that the
pipe server is SYSTEM (SID `S-1-5-18`) before trusting it.  Use
`--server-account SID` if the service runs under a different account.  For
development with `python -m sigmatch run` (which runs as an elevated
administrator, not SYSTEM), start the GUI with `--allow-elevated-server`.

If the service is not running, the GUI shows an inline error with **Retry** and
keeps trying to reconnect.

### Packaging the GUI

`sigmatch_gui/sigmatch-gui.spec` builds a standalone `sigmatch-gui.exe` with the
`requireAdministrator` manifest in `sigmatch_gui/sigmatch-gui.manifest`.  Sign
the binary, install it under an admin-write-only directory such as
`C:\Program Files\sigmatch\`, and point `ServiceConfig.allowed_gui_exe` /
`gui_thumbprint` at it.

```powershell
python -m pip install pyinstaller
pyinstaller sigmatch_gui/sigmatch-gui.spec
```

## Windows service (headless)

The service starts at boot (unless `--startup manual` is used), writes every
match to the Windows Application event log and a JSONL file, and streams live
events to the GUI while one is connected.

```powershell
# Install, configure and start the service (LocalSystem, automatic startup).
# --allowed-gui-exe is strongly recommended for a hardened deployment.
python -m sigmatch service install --rules Z:\sigma `
    --allowed-gui-exe "C:\Program Files\sigmatch\sigmatch-gui.exe" `
    --gui-thumbprint "THUMBPRINT"

# Convenience launchers
python sigmatch_service.py install --rules Z:\sigma
sigmatch-service install --rules Z:\sigma
```

Common options for `install`:

* `--allowed-gui-exe PATH` - the only GUI image allowed to connect.  The
  service verifies the client image path, elevation, Administrators membership,
  High integrity and (by default) its Authenticode signature before sending
  `hello` or any events.
* `--gui-thumbprint THUMBPRINT` - expected signer thumbprint for the configured
  GUI binary.
* `--no-gui-signature-check` - skip the Authenticode check (development only).
* `--allow-dev-gui` - allow the GUI to connect with the per-start token in
  `%ProgramData%\sigmatch\gui.secret` (regenerated on each service start and
  removed when the pipe server closes).  Use only for development.  A custom
  `--service-name` uses `gui-<name>.secret`; pass that path to the GUI with
  `--gui-token-file`.
* `--pipe-name NAME` - named-pipe path (default `\\.\pipe\sigmatch`).
* `--json-out PATH` - JSONL alert file (default
  `%ProgramData%\sigmatch\alerts.jsonl`).
* `--no-event-log` - disable Windows event log alerts.
* `--startup auto|delayed|manual|disabled` and `--no-start` control startup.
* `--service-name NAME` installs a separate instance; its configuration and
  default alert/log files get a name suffix.
* `--all-rule-sets`, `--min-level` and `--status` filter rules exactly like
  `sigmatch run`.
* `--username ACCOUNT --password PASSWORD` runs the service as another account;
  the default is `LocalSystem`, which can read ETW and manage Sysmon.

Control and inspect it with:

```powershell
python -m sigmatch service status
python -m sigmatch service restart
python -m sigmatch service stop
python -m sigmatch service uninstall

# Read recent service alerts from the Application log
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='sigmatch'} -MaxEvents 20
```

The installer writes `%ProgramData%\sigmatch\service.json` and a rotating
service log to `%ProgramData%\sigmatch\service.log`.  Re-run `service install`
with new options to update the configuration; the service is stopped, updated
and started again.  The installer also configures SCM recovery actions so an
unexpected service failure is retried after 5, 10 and 30 seconds.

To test the exact service configuration in a console first (Ctrl+C stops it):

```powershell
python -m sigmatch service debug --config C:\ProgramData\sigmatch\service.json
```

## IPC protocol

The service creates `\\.\pipe\sigmatch` with a protected DACL
(`D:P(A;;GA;;;SY)(A;;GA;;;BA)`), a High mandatory integrity label
(`S:(ML;;NRNW;;;HI)`), `PIPE_REJECT_REMOTE_CLIENTS` and
`FILE_FLAG_FIRST_PIPE_INSTANCE`.  Only SYSTEM and elevated Administrators can
connect, and another process cannot squat the pipe name.

Messages are newline-delimited JSON:

* **Service -> GUI:** `hello` (state, rule/file/total counts, optional warning
  or error `Problem`), `progress` (`stage`, `current`, `total`, `path`),
  `status` (`running`, `error`, totals) and `event` (event fields plus the
  matched rule metadata).
* **GUI -> Service:** `retry` (reload rules / restart ETW after an error) and,
  in dev mode, `auth` with the per-start token.

The service never blocks on the GUI: events are pushed through a bounded queue
(2000 messages by default) that drops the oldest unmatched event first, and
publishing is a no-op when no GUI is connected.

## Running in the foreground

`sigmatch run` runs the exact same `Monitor` class as the service, with text
or JSON alerts on stdout and an optional JSONL file.  It starts ETW before
compiling rules so events written during a cold rule load are queued instead of
lost.  It also starts the GUI named-pipe server by default (disable it with
`--no-pipe`).

```powershell
# Follow live events for 5 minutes, print human-readable alerts and stats
python -m sigmatch run --rules Z:\sigma --duration 300 --stats

# Write JSONL alerts while following live events
python -m sigmatch run --rules Z:\sigma --format json `
    --json-out Z:\alerts.jsonl

# Only medium and above, stable/test rules
python -m sigmatch run --min-level medium --status stable --status test
```

For the GUI to connect to a foreground run, start it with
`--allow-elevated-server` (the foreground process is an elevated administrator,
not SYSTEM).

## Validate the rule set

```powershell
python -m sigmatch validate --rules Z:\sigma --verbose
```

This reports how many rules compiled, how many files were scanned, exceptions,
and the number of rules per Sysmon event ID.  It exits nonzero on compile
errors.

## How logsource mapping works

| Sigma category | Sysmon event IDs |
| --- | --- |
| `process_creation` | 1 |
| `file_change` | 2 |
| `network_connection` | 3 |
| `sysmon_status` | 4 |
| `process_termination` | 5 |
| `driver_load` | 6 |
| `image_load` | 7 |
| `create_remote_thread` | 8 |
| `raw_access_thread`, `raw_access_read` | 9 |
| `process_access` | 10 |
| `file_event` | 11 |
| `registry_add`, `registry_delete` | 12 |
| `registry_set` | 13 |
| `registry_rename` | 14 |
| `registry_event` | 12, 13, 14 |
| `create_stream_hash` | 15 |
| `pipe_created` | 17 |
| `pipe_connected` | 18 |
| `wmi_event` | 19, 20, 21 |
| `dns_query` | 22 |
| `file_delete` | 23, 26 |
| `clipboard_capture` | 24 |
| `process_tampering` | 25 |
| `file_block` | 27, 28 |
| `file_executable_detected` | 29 |
| `sysmon_error` | 255 |

Rules with `service: sysmon` use the `EventID` field in their detection to
choose the Sysmon event type.  Rules for other services (`security`, `system`,
PowerShell, etc.) are skipped because they do not describe Sysmon telemetry.
A small number of generic Windows rules (no category/service) are evaluated
against all Sysmon events.

## Notes and limitations

* Sigma processing pipelines, backend field mappings, and aggregation
  conditions (`| count() > N`) are not applied.  The rules are evaluated as
  written against Sysmon field names.
* Event 3 (network), 7 (image load), 10 (process access), etc. do not contain
  process command lines by default.  Rules that require those context fields
  only match events that carry them.
* Rule coverage depends on the Sysmon configuration.  If a Sysmon event type
  is not enabled, no matching alert can be generated.
* Sigma string matching is case-insensitive by default; use `|cased` for the
  rare case-sensitive value.  `|re` follows Sigma's case-sensitive default
  unless `|i` is present.
* Rules are found with `os.scandir` (no per-file `Path.resolve()`), read in
  parallel, parsed with PyYAML's libyaml loader when available, and compiled
  with literal fast paths instead of one regex per value.  That keeps a cold
  load of the full SigmaHQ tree to roughly a second on a local disk and a
  couple of seconds on a network share.
* Compiled rules are cached under `%LOCALAPPDATA%\sigmatch\rule-cache`
  (or `$XDG_CACHE_HOME/sigmatch/rule-cache`).  The cache is validated against
  every rule file's size and nanosecond modification time, so edits and new
  files invalidate it automatically.  A warm start takes well under a second.
  Set `SIGMATCH_RULE_CACHE=0` to bypass the cache, or
  `SIGMATCH_RULE_CACHE_DIR` to put it somewhere else.
* ETW has no `EventRecordID` (the EventLog service assigns it), so JSON alerts
  from `run` carry `"EventRecordID": null` and text alerts omit `record=`.
  No shipped SigmaHQ rule references that field.
* `Security_UserID` comes from the EventLog XML header and is not part of the
  Sysmon ETW payload; no shipped rule references it either.
* The desktop UI reconstructs EventLog-style XML for ETW events in the raw
  view, because ETW events have no source XML document.
* The service no longer shows `WTSSendMessageW` message boxes.  High/critical
  notifications are the GUI's `QSystemTrayIcon` responsibility; durable alerts
  still go to the event log and JSONL file even when no GUI is connected.

## Why ETW (measured)

The EventLog service publishes channel records in batches: a subscription sees
an event ~250-485 ms (p50) after it is written, with a tail beyond 1 s.  ETW
delivers each event as Sysmon writes it.  Measured on the same triggers
(`cmd.exe /cwhoami`, Sysmon 15.x, Windows 11 VM):

| Path | transport (write -> consumer) | process create -> alert |
| --- | --- | --- |
| EventLog `EvtSubscribe` | p50 250-485 ms, max >1 s | p50 ~484 ms |
| Sysmon ETW | p50 13 ms (min 4, max 17) | p50 ~25 ms, max ~32 ms |

A burst of 300 triggers (561 events/s delivered) matched every event with
`lost=0`.  Rule matching itself is ~8 ms per process-create event (1,194 rules
apply to event ID 1), so it is now a comparable share of the total.

`pyetwkit.next_event_timeout()` holds the GIL for the whole timeout, which
starves other Python threads (a 5 ms sleeper became a 203 ms sleeper with a
200 ms timeout).  `sigmatch` therefore polls with `try_next_event()` and sleeps
in Python, which releases the GIL.

## Development and testing

```powershell
python -m pip install -r requirements.txt
python -m pytest -q
```

Most tests run fast in pure Python without administrator rights, ETW, Sysmon or
PyQt6:

* `tests/test_monitor.py` - `FakeEventSource`, fake sinks/IPC, stats,
  `max_events`, shutdown and per-sink error isolation.
* `tests/test_config.py`, `tests/test_sinks.py`, `tests/test_ipc.py` -
  configuration, formatting, JSONL/event-log sinks, IPC framing, bounded-queue
  backpressure and security constants.
* `tests/gui/test_gui.py` - the PyQt6 window driven by synthetic `hello`,
  `progress`, `status` and `event` payloads (table rows, matched-only filter,
  severity colours, details tabs, raw XML, banners, tray notifications).

Optional elevated end-to-end tests:

```powershell
# Real ETW + Sysmon + GUI named pipe
$env:SIGMATCH_RUN_LIVE_TESTS = "1"
python -m pytest tests/gui/test_gui.py -q

# Install, start, alert, restart and remove a temporary Windows service
$env:SIGMATCH_RUN_SERVICE_TEST = "1"
python -m pytest tests/test_windows_service.py -q
```

Validation performed during development:

* 3,164 SigmaHQ rule files scanned, 1,881 Sysmon-applicable rules compiled,
  0 compile errors.
* Extended collections (`rules-emerging-threats`, `rules-threat-hunting`,
  `rules-compliance`, `rules-dfir`): 2,256 rules, 0 compile errors.
* Sysmon 15.22 live end-to-end tests matched event IDs 1, 2, 3, 4, 5, 7, 8, 9,
  10, 11, 13, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 27 and 29.
* Event-ID mapping also covers 6 (driver load), 12, 14, 26, 28 and 255; those
  paths are exercised by unit tests and category mapping validation.
