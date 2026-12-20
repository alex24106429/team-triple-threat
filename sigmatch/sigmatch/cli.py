"""Command-line interface for sigmatch.

Commands:

* ``sigmatch validate`` - compile rules and report statistics/errors.
* ``sigmatch run`` - run the exact service :class:`~sigmatch.monitor.Monitor`
  loop in the foreground (ETW + rules + sinks + named-pipe IPC).
* ``sigmatch service ...`` - install/control the headless Windows service.
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .config import (
    ServiceConfig,
    default_gui_token_path,
    normalize_config_paths,
)
from .events import SYSMON_CHANNEL
from .ipc import DEFAULT_PIPE_NAME, PipeServer
from .llm_settings import LLMSettingsStore
from .monitor import Monitor, MonitorStats
from .rules import (
    LoadResult,
    RuleSet,
    default_rule_paths,
    expand_rule_paths,
    load_rules,
)
from .sinks import JsonlSink, JsonTextSink, TextSink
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
    install.add_argument(
        "--pipe-name",
        default=DEFAULT_PIPE_NAME,
        metavar="NAME",
        help=f"Named-pipe path (default: {DEFAULT_PIPE_NAME}).",
    )
    install.add_argument(
        "--allowed-gui-exe",
        default=None,
        metavar="PATH",
        help=(
            "Absolute path of the only GUI executable allowed to connect. "
            "When set, the service verifies the image path and Authenticode "
            "signature before sending hello or events."
        ),
    )
    install.add_argument(
        "--gui-thumbprint",
        default=None,
        metavar="THUMBPRINT",
        help="Expected Authenticode signer thumbprint for --allowed-gui-exe.",
    )
    install.add_argument(
        "--no-gui-signature-check",
        action="store_true",
        help="With --allowed-gui-exe, skip the Authenticode signature check (dev only).",
    )
    install.add_argument(
        "--allow-dev-gui",
        action="store_true",
        help=(
            "Allow the GUI to connect with the per-start token in "
            "%%ProgramData%%\\sigmatch\\gui.secret. Use only for development."
        ),
    )
    install.add_argument(
        "--gui-token-path",
        default=None,
        metavar="PATH",
        help="Override the dev-mode GUI token file location.",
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
        help="Run the service monitor in the foreground (no SCM registration).",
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

    run = subparsers.add_parser(
        "run",
        parents=[common],
        help="Run the service monitor in the foreground (ETW + rules + sinks + IPC).",
    )
    run.add_argument(
        "--channel",
        default=SYSMON_CHANNEL,
        help="Sysmon channel (ETW consumption is fixed to the Sysmon provider).",
    )
    run.add_argument(
        "--duration",
        type=float,
        default=None,
        metavar="SECONDS",
        help="Stop after this many seconds.",
    )
    run.add_argument(
        "--pipe-name",
        default=DEFAULT_PIPE_NAME,
        metavar="NAME",
        help=f"Named-pipe path for the GUI (default: {DEFAULT_PIPE_NAME}).",
    )
    run.add_argument(
        "--no-pipe",
        action="store_true",
        help="Do not start the GUI named-pipe server.",
    )
    run.add_argument(
        "--no-dev-gui",
        action="store_true",
        help="Require a configured signed GUI instead of the dev token handshake.",
    )
    run.add_argument(
        "--gui-token-path",
        default=None,
        metavar="PATH",
        help="Override the dev-mode GUI token file location.",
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


def _progress_printer(args: argparse.Namespace):
    if args.quiet:
        return None
    last = {"discovering": -1, "loading": -1}

    def progress(stage: str, current: int, total: int, path: str) -> None:
        if stage == "discovering":
            if current == 1 or current - last["discovering"] >= 100:
                print(
                    f"[sigmatch] discovering rule files: {current:,} found",
                    file=sys.stderr,
                )
                last["discovering"] = current
        elif stage == "loading":
            if current == 1 or current == total or current - last["loading"] >= 100:
                print(
                    f"[sigmatch] loading rules: {current:,} / {total:,}",
                    file=sys.stderr,
                )
                last["loading"] = current

    return progress


def _load(
    args: argparse.Namespace,
    *,
    require_rules: bool = True,
    progress: callable | None = None,
) -> tuple[LoadResult, RuleSet, list[str]]:
    paths = _flatten_rule_args(args.rules)
    if not paths:
        paths = [str(p) for p in default_rule_paths()]
    expanded = expand_rule_paths(paths, all_rule_sets=args.all_rule_sets)
    expanded_strings = [str(path) for path in expanded]
    printer = _progress_printer(args)

    def on_progress(stage: str, current: int, total: int, path: str) -> None:
        if printer is not None:
            printer(stage, current, total, path)
        if progress is not None:
            progress(stage, current, total, path)

    try:
        result = load_rules(
            expanded_strings,
            min_level=args.min_level,
            statuses=args.status,
            progress=on_progress,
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


def _print_stats(stats: MonitorStats) -> None:
    print("[sigmatch] stats:", file=sys.stderr)
    print(
        f"  events={stats.events} matches={stats.matches} "
        f"elapsed={stats.elapsed:.2f}s rate={stats.rate:.1f}/s",
        file=sys.stderr,
    )
    if stats.event_ids:
        top_events = ", ".join(
            f"{eid}:{count}" for eid, count in stats.event_ids.most_common(8)
        )
        print(f"  events by id: {top_events}", file=sys.stderr)
    if stats.rule_counts:
        top_rules = ", ".join(
            f"{count}x {title}" for title, count in stats.rule_counts.most_common(8)
        )
        print(f"  top rules: {top_rules}", file=sys.stderr)


def _run_logger(verbose: bool) -> logging.Logger:
    logger = logging.getLogger("sigmatch.run")
    logger.handlers.clear()
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)-8s %(message)s"))
    logger.addHandler(handler)
    logger.setLevel(logging.DEBUG if verbose else logging.WARNING)
    logger.propagate = False
    return logger


def _run_config(args: argparse.Namespace) -> ServiceConfig:
    rules = _flatten_rule_args(args.rules)
    if not rules:
        rules = [str(path) for path in default_rule_paths()]
    config = ServiceConfig(
        service_name="sigmatch-run",
        rules=rules,
        all_rule_sets=args.all_rule_sets,
        min_level=args.min_level,
        statuses=list(args.status or []),
        json_out=str(args.json_out or ""),
        event_log=False,
        event_source="sigmatch",
        log_file="",
        log_level="DEBUG" if args.verbose else "WARNING",
        max_events=args.max_events,
        channel=args.channel,
        pipe_name=args.pipe_name,
        allow_dev_gui=not args.no_dev_gui,
        allowed_gui_exe="",
        gui_token_path=str(
            args.gui_token_path or default_gui_token_path()
        ),
    )
    normalize_config_paths(config, base=Path.cwd())
    return config


def _cmd_run(args: argparse.Namespace) -> int:
    config = _run_config(args)
    logger = _run_logger(args.verbose)

    sinks = []
    if args.format == "json":
        sinks.append(JsonTextSink())
    else:
        sinks.append(TextSink())
    if config.json_out:
        sinks.append(JsonlSink(config.json_out, logger=logger))

    settings_store = LLMSettingsStore(service_name=config.service_name)
    pipe = PipeServer(
        pipe_name=config.pipe_name,
        queue_size=config.pipe_queue_size,
        max_instances=config.pipe_max_instances,
        allow_dev_gui=config.allow_dev_gui,
        token_path=config.gui_token_path,
        on_settings_get=settings_store.public,
        on_settings_set=settings_store.update,
        logger=logger,
        enabled=not args.no_pipe,
    )
    source = EtwSource(
        config.channel,
        duration=args.duration,
        poll_interval=config.poll_interval,
    )
    monitor: Monitor | None = None
    try:
        pipe.start()
        if not args.quiet:
            print(
                f"[sigmatch] monitoring {config.channel}; press Ctrl+C to stop",
                file=sys.stderr,
            )
            if pipe.enabled:
                print(
                    f"[sigmatch] GUI pipe: {config.pipe_name} "
                    f"(dev handshake: {'yes' if config.allow_dev_gui else 'no'})",
                    file=sys.stderr,
                )
        pipe.publish_hello(
            "loading",
            rules_count=0,
            files_scanned=0,
            total_events=0,
            total_matches=0,
        )
        # Start ETW before compiling rules: the consumer buffers events while
        # Python is busy, so no event is lost during a cold rule load.
        source.start()
        result, ruleset, _ = _load(args, progress=pipe.publish_progress)
        pipe.publish_hello(
            "running",
            rules_count=len(ruleset),
            files_scanned=result.files_scanned,
            total_events=0,
            total_matches=0,
        )
        monitor = Monitor(
            source,
            ruleset,
            sinks,
            ipc=pipe,
            logger=logger,
            max_events=config.max_events,
        )
        stats = monitor.run()
    except SourceError as exc:
        print(f"[sigmatch] {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        if monitor is not None:
            monitor.stop()
        else:
            source.close()
        return 130
    except Exception as exc:
        logger.exception("sigmatch run failed")
        print(
            f"[sigmatch] unexpected error: {type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        return 1
    finally:
        for sink in sinks:
            try:
                sink.close()
            except Exception:
                pass
        # Monitor.run closes the source; closing again is idempotent and
        # covers interrupts between Monitor construction and run().
        source.close()
        pipe.close()

    if args.stats:
        _print_stats(stats)
    return 0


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
        from .windows_service import cli_service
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
        argv = ["run", *argv]

    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "run":
        return _cmd_run(args)
    if args.command == "validate":
        return _cmd_validate(args)
    if args.command == "service":
        return _cmd_service(args)
    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
