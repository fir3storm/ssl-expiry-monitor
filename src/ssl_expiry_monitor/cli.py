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
from ssl_expiry_monitor.prometheus import format_prometheus
from ssl_expiry_monitor.report import format_json, format_text
from ssl_expiry_monitor.runner import HostError, RunResult, overall_exit_code, run_once

_VERSION_TEXT = f"ssl-expiry-monitor {__version__} - powered by Abhirup Guha"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ssl-expiry-monitor",
        description=(
            "Check TLS certificate expiry for a list of hosts and, optionally, "
            "send alerts via SMTP or webhook. One-shot, suitable for cron."
        ),
    )
    parser.add_argument(
        "--config",
        type=str,
        default=None,
        help=(
            "Path to a TOML config file. Opens menu if no config, hosts, "
            "hosts file, or validation flag is given."
        ),
    )
    parser.add_argument(
        "--hosts",
        nargs="+",
        default=None,
        metavar="HOST:PORT",
        help="Quick mode: check-only, no email. May list multiple host:port.",
    )
    parser.add_argument(
        "--hosts-file",
        type=str,
        default=None,
        help="Read quick-mode hosts from a file, one host:port per line.",
    )
    parser.add_argument(
        "--validate-config",
        type=str,
        default=None,
        metavar="PATH",
        help="Validate a TOML config file and exit.",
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
        "--menu",
        action="store_true",
        help="Open the interactive menu.",
    )
    parser.add_argument(
        "--format",
        choices=["text", "json", "prometheus"],
        default="text",
        help="Output format (default: text).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=_VERSION_TEXT,
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.validate_config is not None:
        return _validate_config_file(args.validate_config)

    if args.menu or (args.hosts is None and args.hosts_file is None and args.config is None):
        return run_menu()

    if args.hosts is not None or args.hosts_file is not None:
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
                retry_attempts=config.general.retry_attempts,
                retry_delay_seconds=config.general.retry_delay_seconds,
                concurrent_checks=config.general.concurrent_checks,
                state_file=config.general.state_file,
            ),
        )

    result = run_once(config, dry_run=args.dry_run)
    lowest = min(config.general.thresholds_days)
    print(_render(result, args.format, dry_run=args.dry_run))
    return overall_exit_code(result, lowest_threshold=lowest)


def run_menu() -> int:
    last_exit_code = 0
    while True:
        print(
            "\nssl-expiry-monitor\n"
            "1. Quick check hosts\n"
            "2. Run config file\n"
            "3. Dry-run config alerts\n"
            "4. Validate config\n"
            "5. Show version\n"
            "6. Exit\n"
        )
        choice = input("Select option: ").strip()

        if choice == "1":
            last_exit_code = _menu_quick_check()
        elif choice == "2":
            last_exit_code = _menu_run_config(dry_run=False)
        elif choice == "3":
            last_exit_code = _menu_run_config(dry_run=True)
        elif choice == "4":
            last_exit_code = _menu_validate_config()
        elif choice == "5":
            print(_VERSION_TEXT)
            last_exit_code = 0
        elif choice == "6":
            print("Goodbye.")
            return last_exit_code
        else:
            print("Invalid choice. Enter a number from 1 to 6.")
            last_exit_code = 2


def _menu_quick_check() -> int:
    raw_hosts = input("Hosts (space-separated host:port): ").strip()
    if not raw_hosts:
        print("No hosts entered.")
        return 2
    return main(["--hosts", *raw_hosts.split()])


def _menu_run_config(*, dry_run: bool) -> int:
    config_path = _menu_config_path()
    if config_path is None:
        return 2

    argv = ["--config", config_path]
    if dry_run:
        argv.append("--dry-run")
    return main(argv)


def _menu_validate_config() -> int:
    config_path = _menu_config_path()
    if config_path is None:
        return 2

    try:
        load_config(Path(config_path))
    except ConfigError as error:
        print(f"config invalid: {error}")
        return 2

    print("config ok")
    return 0


def _menu_config_path() -> str | None:
    config_path = input("Config path: ").strip()
    if not config_path:
        print("No config path entered.")
        return None
    return config_path


def _run_quick_mode(args: argparse.Namespace) -> int:
    host_values = _load_quick_host_values(args)
    if host_values is None:
        return 2

    hosts = _parse_host_args(host_values)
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


def _load_quick_host_values(args: argparse.Namespace) -> list[str] | None:
    values: list[str] = []
    if args.hosts:
        values.extend(args.hosts)
    if args.hosts_file:
        try:
            values.extend(_read_hosts_file(Path(args.hosts_file)))
        except OSError as error:
            print(f"error: cannot read hosts file: {error}", file=sys.stderr)
            return None
    if not values:
        print("error: at least one host is required", file=sys.stderr)
        return None
    return values


def _read_hosts_file(path: Path) -> list[str]:
    hosts: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            hosts.append(stripped)
    return hosts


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


def _validate_config_file(config_path: str) -> int:
    try:
        load_config(Path(config_path))
    except ConfigError as error:
        print(f"config invalid: {error}", file=sys.stderr)
        return 2
    print("config ok")
    return 0


def _render(result: RunResult, output_format: str, *, dry_run: bool) -> str:
    if output_format == "json":
        return format_json(result, dry_run=dry_run)
    if output_format == "prometheus":
        return format_prometheus(result, dry_run=dry_run)
    return format_text(result, dry_run=dry_run)


if __name__ == "__main__":
    sys.exit(main())
