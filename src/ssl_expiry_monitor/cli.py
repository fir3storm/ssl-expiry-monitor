# SPDX-License-Identifier: Apache-2.0
"""Command-line entry point for ssl-expiry-monitor."""

from __future__ import annotations

import argparse
import sys
from dataclasses import replace
from pathlib import Path

from ssl_expiry_monitor import __version__
from ssl_expiry_monitor.cert_checker import CertCheckError, check_host
from ssl_expiry_monitor.config import (
    Config,
    ConfigError,
    GeneralConfig,
    HostConfig,
    SmtpConfig,
    load_config,
)
from ssl_expiry_monitor.report import format_json, format_text
from ssl_expiry_monitor.runner import HostError, RunResult, overall_exit_code, run_once


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ssl-expiry-monitor",
        description=(
            "Check TLS certificate expiry for a list of hosts and, optionally, "
            "email alerts via SMTP. One-shot, suitable for cron."
        ),
    )
    parser.add_argument(
        "--config",
        type=str,
        default=None,
        help="Path to a TOML config file (required unless --hosts is given).",
    )
    parser.add_argument(
        "--hosts",
        nargs="+",
        default=None,
        metavar="HOST:PORT",
        help="Quick mode: check-only, no email. May list multiple host:port.",
    )
    parser.add_argument(
        "--alert-threshold",
        type=int,
        default=None,
        help="Override the config's thresholds_days with a single value.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Do not send emails; print what would be sent.",
    )
    parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"ssl-expiry-monitor {__version__} — powered by Abhirup Guha",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.hosts is None and args.config is None:
        parser.error("either --config or --hosts is required")

    if args.hosts is not None:
        return _run_quick_mode(args)

    try:
        config = load_config(Path(args.config))
    except ConfigError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    if args.alert_threshold is not None:
        if args.alert_threshold <= 0:
            print("error: --alert-threshold must be positive", file=sys.stderr)
            return 2
        config = replace(
            config,
            general=GeneralConfig(
                thresholds_days=[args.alert_threshold],
                timeout_seconds=config.general.timeout_seconds,
            ),
        )

    result = run_once(config, dry_run=args.dry_run)
    lowest = min(config.general.thresholds_days)
    print(_render(result, args.format, dry_run=args.dry_run))
    return overall_exit_code(result, lowest_threshold=lowest)


def _run_quick_mode(args: argparse.Namespace) -> int:
    hosts = _parse_host_args(args.hosts)
    if hosts is None:
        return 2
    config = _build_quick_config(hosts)

    result = RunResult()
    for host in config.hosts:
        try:
            info = check_host(host, config.general.timeout_seconds)
        except CertCheckError as error:
            result.errors.append(HostError(host=host, message=str(error)))
            continue
        result.infos.append(info)

    print(_render(result, args.format, dry_run=args.dry_run))
    return 2 if result.errors else 0


def _parse_host_args(values: list[str]) -> list[HostConfig] | None:
    parsed: list[HostConfig] = []
    for value in values:
        try:
            hostname, port_str = value.rsplit(":", maxsplit=1)
        except ValueError:
            print(f"error: expected host:port, got {value!r}", file=sys.stderr)
            return None
        if not hostname or not port_str:
            print(f"error: expected host:port, got {value!r}", file=sys.stderr)
            return None
        try:
            port = int(port_str)
        except ValueError:
            print(f"error: port must be an integer, got {port_str!r}", file=sys.stderr)
            return None
        if not (1 <= port <= 65535):
            print(f"error: port must be in range 1-65535, got {port}", file=sys.stderr)
            return None
        parsed.append(HostConfig(hostname=hostname, port=port, sni=hostname))
    return parsed


def _build_quick_config(hosts: list[HostConfig]) -> Config:
    return Config(
        general=GeneralConfig(thresholds_days=[1], timeout_seconds=10),
        hosts=hosts,
        smtp=SmtpConfig(
            host="",
            port=0,
            starttls=False,
            username_env="",
            password_env="",
            from_addr="",
            to_addrs=[""],
        ),
    )


def _render(result: RunResult, output_format: str, *, dry_run: bool) -> str:
    if output_format == "json":
        return format_json(result, dry_run=dry_run)
    return format_text(result, dry_run=dry_run)


if __name__ == "__main__":
    sys.exit(main())
