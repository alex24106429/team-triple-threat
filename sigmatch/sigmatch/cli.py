"""Command-line interface for sigmatch."""

from __future__ import annotations

import argparse
import sys
import time
from collections import Counter
from typing import Iterable, Sequence

from . import __version__
from .alerts import alert_json as _alert_json
from .alerts import format_text as _format_text
from .events import SYSMON_CHANNEL, SysmonEvent
from .rules import (
    LoadResult,
    Rule,
    RuleSet,
    default_rule_paths,
    expand_rule_paths,
    load_rules,
)
from .sources import EtwSource, SourceError


def _flatten_rule_args(values: Sequence[Sequence[str]] | None) -> list[str]:
    if not values:
        return []
    return [item for group in values for item in group]


def _build_common_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument(
        "-r",
        "--rules",
        action="append",
        nargs="+",
        metavar="PATH",
        help="Sigma rule file/directory (repeatable). Defaults to sigma/rules.",
    )
    parser.add_argument(
        "--all-rule-sets",
        action="store_true",
        help="When PATH is a Sigma repository root, also load the extra rule collections.",
    )
    parser.add_argument(
        "--min-level",
        choices=["informational", "low", "medium", "high", "critical"],
        default=None,
        help="Only load rules at or above this level.",
    )
    parser.add_argument(
        "--status",
        action="append",
        metavar="STATUS",
        help="Only load rules with this status (repeatable, e.g. stable, test).",
    )
    parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Alert format on stdout (default: text).",
    )
    parser.add_argument(
        "--json-out",
        metavar="PATH",
        help="Append JSONL alerts to this file.",
    )
    parser.add_argument(
        "--max-events",
        type=int,
        default=None,
        metavar="N",
        help="Stop after processing N events (useful for tests).",
    )
    parser.add_argument(
        "--stats",
        action="store_true",
        help="Print processing statistics to stderr on exit.",
    )
    parser.add_argument("-q", "--quiet", action="store_true", help="Suppress the startup banner.")
    parser.add_argument("-v", "--verbose", action="store_true", help="Show detailed rule-loading errors.")
    return parser


def _build_service_parser(
    parser: argparse.ArgumentParser | None = None,
) -> argparse.ArgumentParser:
    """Add the ``sigmatch service ...`` command tree to *parser*."""

    if parser is None:
        parser = argparse.ArgumentParser(
            prog="sigmatch service",
            description="Install, control and debug the headless Windows service.",
        )
    actions = parser.add_subparsers(dest="service_action", required=True)

    install = actions.add_parser(
        "install",
        help="Install or update the service and its configuration.",
    )
    install.add_argument(
        "--service-name",
        default="sigmatch",
        metavar="NAME",
        help="Windows service name (default: sigmatch).",
    )
    install.add_argument(
        "--display-name",
        default=None,
        metavar="TEXT",
        help="Service display name shown in Services.msc.",
    )
    install.add_argument(
        "--startup",
        choices=["auto", "delayed", "manual", "disabled"],
        default="auto",
        help="Service startup type (default: auto).",
    )
    install.add_argument(
        "--no-start",
        action="store_true",
        help="Install/update the service without starting it.",
    )
    install.add_argument(
        "--username",
        default=None,
        metavar="ACCOUNT",
        help="Run the service as this account (default: LocalSystem).",
    )
    install.add_argument(
        "--password",
        default=None,
        metavar="PASSWORD",
        help="Password for --username.",
    )
    install.add_argument(
        "--config",
        default=None,
        metavar="PATH",
        help="Configuration file (default: %%ProgramData%%\\sigmatch\\service.json).",
    )
    install.add_argument(
        "-r",
        "--rules",
        action="append",
        nargs="+",
        metavar="PATH",
        help="Sigma rule file/directory (repeatable). Defaults to sigma/rules.",
    )
    install.add_argument(
        "--all-rule-sets",
        action="store_true",
        help="Also load the emerging-threats, threat-hunting, compliance and DFIR collections.",
    )
    install.add_argument(
        "--min-level",
        choices=["informational", "low", "medium", "high", "critical"],
        default=None,
        help="Only load rules at or above this level.",
    )
    install.add_argument(
        "--status",
        action="append",
        metavar="STATUS",
        help="Only load rules with this status (repeatable, e.g. stable, test).",
    )
    install.add_argument(
        "--json-out",
        default=None,
        metavar="PATH",
        help="Append JSONL alerts to this file (default: %%ProgramData%%\\sigmatch\\alerts.jsonl).",
    )
    install.add_argument(
        "--no-event-log",
        action="store_true",
        help="Do not write alerts to the Windows Application event log.",
    )
    install.add_argument(
        "--notify-level",
        choices=["critical", "high", "medium", "low", "informational", "off"],
        default="high",
        help="Minimum level for an interactive desktop notification (default: high).",
    )
    install.add_argument(
        "--notify-cooldown",
        type=float,
        default=2.0,
        metavar="SECONDS",
        help="Minimum seconds between desktop notifications (default: 2).",
    )
    install.add_argument(
        "--no-notify",
        action="store_true",
        help="Disable interactive desktop notifications.",
    )
    install.add_argument(
        "--log-file",
        default=None,
        metavar="PATH",
        help="Service log file (default: %%ProgramData%%\\sigmatch\\service.log).",
    )
    install.add_argument(
        "--log-level",
        choices=["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
        default="INFO",
        help="Service log level (default: INFO).",
    )
    install.add_argument(
        "--max-events",
        type=int,
        default=None,
        help=argparse.SUPPRESS,
    )
    install.add_argument(
        "--channel",
        default=SYSMON_CHANNEL,
        help=argparse.SUPPRESS,
    )

    uninstall = actions.add_parser(
        "uninstall",
        help="Stop and remove the service.",
    )
    uninstall.add_argument("--service-name", default="sigmatch", metavar="NAME")
    uninstall.add_argument(
        "--keep-config",
        action="store_true",
        help="Keep the service configuration file.",
    )
    uninstall.add_argument(
        "--remove-data",
        action="store_true",
        help="Also delete this service's alert and log files.",
    )

    for action, help_text in (
        ("start", "Start the service."),
        ("stop", "Stop the service."),
        ("restart", "Restart the service."),
        ("status", "Show service state and configuration paths."),
    ):
        command = actions.add_parser(action, help=help_text)
        command.add_argument("--service-name", default="sigmatch", metavar="NAME")

    debug = actions.add_parser(
        "debug",
        help="Run the monitor in the foreground (no Windows service registration).",
    )
    debug.add_argument("--service-name", default="sigmatch", metavar="NAME")
    debug.add_argument(
        "--config",
        default=None,
        metavar="PATH",
        help="Configuration file (default: the installed service's config).",
    )
    return parser


def _build_parser() -> argparse.ArgumentParser:
    common = _build_common_parser()
    parser = argparse.ArgumentParser(
        prog="sigmatch",
        description="Match SigmaHQ rules against Microsoft Sysmon events in real time.",
    )
    parser.add_argument("--version", action="version", version=f"sigmatch {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    live = subparsers.add_parser(
        "live",
        parents=[common],
        help="Follow the live Sysmon ETW provider.",
    )
    live.add_argument(
        "--channel",
        default=SYSMON_CHANNEL,
        help="Sysmon channel (ETW consumption is fixed to the Sysmon provider).",
    )
    live.add_argument(
        "--duration",
        type=float,
        default=None,
        metavar="SECONDS",
        help="Stop after this many seconds.",
    )

    subparsers.add_parser(
        "validate",
        parents=[common],
        help="Load and compile rules, then report statistics and errors.",
    )
    service = subparsers.add_parser(
        "service",
        help="Install and control the headless Windows service.",
    )
    _build_service_parser(service)
    return parser


def _load(
    args: argparse.Namespace, *, require_rules: bool = True
) -> tuple[LoadResult, RuleSet, list[str]]:
    paths = _flatten_rule_args(args.rules)
    if not paths:
        paths = [str(p) for p in default_rule_paths()]
    expanded = expand_rule_paths(paths, all_rule_sets=args.all_rule_sets)
    expanded_strings = [str(path) for path in expanded]

    try:
        result = load_rules(
            expanded_strings,
            min_level=args.min_level,
            statuses=args.status,
        )
    except (FileNotFoundError, OSError) as exc:
        raise SystemExit(f"[sigmatch] {exc}") from exc

    if not args.quiet:
        print(
            f"[sigmatch] loaded {len(result.rules)} Sysmon rules from "
            f"{len(expanded_strings)} path(s), scanned {result.files_scanned} files",
            file=sys.stderr,
        )
        skipped = {key: value for key, value in result.skipped.items() if not key.startswith("loaded:")}
        if skipped:
            detail = ", ".join(f"{key}={value}" for key, value in sorted(skipped.items()))
            print(f"[sigmatch] skipped: {detail}", file=sys.stderr)
        if result.duplicates:
            print(f"[sigmatch] duplicate rule ids: {result.duplicates}", file=sys.stderr)
        if result.errors:
            print(f"[sigmatch] {len(result.errors)} rule(s) failed to load:", file=sys.stderr)
            errors = result.errors if args.verbose else result.errors[:10]
            for error in errors:
                print(f"  - {error.path}: {error.message}", file=sys.stderr)
            if not args.verbose and len(result.errors) > len(errors):
                print("  ... use --verbose for all errors", file=sys.stderr)

    if require_rules and not result.rules:
        raise SystemExit("No Sysmon-compatible rules were loaded.")

    return result, RuleSet(result.rules), expanded_strings


def _emit(rule: Rule, event: SysmonEvent, args: argparse.Namespace, json_file) -> None:
    if args.format == "json":
        line = _alert_json(rule, event)
        print(line, flush=True)
        if json_file is not None:
            json_file.write(line + "\n")
            json_file.flush()
    else:
        print(_format_text(rule, event), flush=True)
        if json_file is not None:
            json_file.write(_alert_json(rule, event) + "\n")
            json_file.flush()


def _print_stats(
    stats: Counter[str],
    event_ids: Counter[int],
    rule_counts: Counter[str],
    elapsed: float,
) -> None:
    print("[sigmatch] stats:", file=sys.stderr)
    print(
        f"  events={stats['events']} matches={stats['matches']} "
        f"elapsed={elapsed:.2f}s",
        file=sys.stderr,
    )
    if event_ids:
        top_events = ", ".join(f"{eid}:{count}" for eid, count in event_ids.most_common(8))
        print(f"  events by id: {top_events}", file=sys.stderr)
    if rule_counts:
        top_rules = ", ".join(f"{count}x {title}" for title, count in rule_counts.most_common(8))
        print(f"  top rules: {top_rules}", file=sys.stderr)


def _run(
    events: Iterable[SysmonEvent],
    ruleset: RuleSet,
    args: argparse.Namespace,
    *,
    duration: float | None = None,
) -> int:
    stats: Counter[str] = Counter()
    event_ids: Counter[int] = Counter()
    rule_counts: Counter[str] = Counter()
    started = time.monotonic()
    try:
        json_file = open(args.json_out, "a", encoding="utf-8") if args.json_out else None
    except OSError as exc:
        print(f"[sigmatch] cannot open --json-out file: {exc}", file=sys.stderr)
        return 2

    try:
        for event in events:
            if duration is not None and time.monotonic() - started >= duration:
                break
            stats["events"] += 1
            event_ids[event.event_id] += 1
            for rule in ruleset.match(event.event_id, event.lookup):
                stats["matches"] += 1
                rule_counts[rule.title] += 1
                _emit(rule, event, args, json_file)

            if args.max_events is not None and stats["events"] >= args.max_events:
                break
    finally:
        close = getattr(events, "close", None)
        if close is not None:
            try:
                close()
            except Exception:
                pass
        if json_file is not None:
            json_file.close()

    if args.stats:
        _print_stats(stats, event_ids, rule_counts, time.monotonic() - started)
    return 0


def _cmd_live(args: argparse.Namespace) -> int:
    source = EtwSource(args.channel, duration=args.duration)
    try:
        # Start the trace session first: the ETW consumer drains buffers on its
        # own thread, so events written while rules are compiled are queued
        # instead of being missed (the old EventLog subscription dropped them).
        source.start()
        _, ruleset, _ = _load(args)
        return _run(source, ruleset, args, duration=args.duration)
    except SourceError as exc:
        print(f"[sigmatch] {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    finally:
        source.close()


def _cmd_validate(args: argparse.Namespace) -> int:
    result, ruleset, paths = _load(args, require_rules=False)
    print(f"Paths: {', '.join(paths)}")
    print(f"Files scanned: {result.files_scanned}")
    print(f"Rules loaded: {len(result.rules)}")
    print(f"Rule errors: {len(result.errors)}")
    print(f"Duplicate ids: {result.duplicates}")
    print("Skipped:")
    for key, value in sorted(result.skipped.items()):
        print(f"  {key}: {value}")
    print("Rules by event id:")
    for event_id, count in sorted(result.event_id_counts.items()):
        print(f"  {event_id}: {count}")
    if result.errors:
        print("Errors:")
        for error in result.errors:
            print(f"  {error.path}: {error.message}")
        return 1
    print("Validation OK")
    return 0


def _cmd_service(args: argparse.Namespace) -> int:
    try:
        from .service import cli_service
    except Exception as exc:  # pragma: no cover - import failure is rare
        print(
            f"[sigmatch] cannot load Windows service support: "
            f"{type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        return 2
    return cli_service(args)


def main(argv: Sequence[str] | None = None) -> int:
    # Windows consoles/files default to the ANSI code page; Sysmon fields can
    # contain characters from vendor descriptions that are not representable
    # there.  Use UTF-8 with replacement so an alert can never kill the loop.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass

    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or (argv[0].startswith("-") and argv[0] not in {"-h", "--help", "--version"}):
        argv = ["live", *argv]

    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "live":
        return _cmd_live(args)
    if args.command == "validate":
        return _cmd_validate(args)
    if args.command == "service":
        return _cmd_service(args)
    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
