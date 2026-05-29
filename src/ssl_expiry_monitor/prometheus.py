# SPDX-License-Identifier: Apache-2.0
"""Prometheus text exposition formatting for run results."""

from __future__ import annotations

from collections.abc import Mapping

from ssl_expiry_monitor.runner import RunResult


def format_prometheus(result: RunResult, *, dry_run: bool = False) -> str:
    lines: list[str] = []

    _append_header(
        lines,
        "ssl_expiry_days",
        "Certificate expiry time remaining in days.",
    )
    for info in result.infos:
        lines.append(
            _sample(
                "ssl_expiry_days",
                {
                    "hostname": info.hostname,
                    "port": str(info.port),
                    "sni": info.sni,
                },
                info.days_to_expiry,
            )
        )

    _append_header(
        lines,
        "ssl_expiry_timestamp_seconds",
        "Certificate expiry time as a Unix timestamp in seconds.",
    )
    for info in result.infos:
        lines.append(
            _sample(
                "ssl_expiry_timestamp_seconds",
                {
                    "hostname": info.hostname,
                    "port": str(info.port),
                    "sni": info.sni,
                },
                int(info.not_after.timestamp()),
            )
        )

    _append_header(
        lines,
        "ssl_tls_weak",
        "Whether the negotiated TLS protocol is considered weak.",
    )
    for info in result.infos:
        lines.append(
            _sample(
                "ssl_tls_weak",
                {
                    "hostname": info.hostname,
                    "port": str(info.port),
                    "sni": info.sni,
                    "tls_version": info.tls_version,
                },
                1 if info.weak_tls else 0,
            )
        )

    _append_header(
        lines,
        "ssl_check_error",
        "Whether the SSL check failed for a host.",
    )
    for error in result.errors:
        lines.append(
            _sample(
                "ssl_check_error",
                {
                    "hostname": error.host.hostname,
                    "port": str(error.host.port),
                },
                1,
            )
        )

    _append_header(
        lines,
        "ssl_alert_triggered",
        "Whether an alert threshold was triggered for a host.",
    )
    for alert in result.alerts:
        lines.append(
            _sample(
                "ssl_alert_triggered",
                {
                    "hostname": alert.info.hostname,
                    "port": str(alert.info.port),
                    "threshold_days": str(alert.threshold),
                    "sent": "true" if alert.sent and not dry_run else "false",
                },
                1,
            )
        )

    return "\n".join(lines) + "\n"


def _append_header(lines: list[str], name: str, help_text: str) -> None:
    lines.append(f"# HELP {name} {help_text}")
    lines.append(f"# TYPE {name} gauge")


def _sample(name: str, labels: Mapping[str, str], value: int) -> str:
    rendered_labels = ",".join(
        f'{label_name}="{_escape_label_value(label_value)}"'
        for label_name, label_value in labels.items()
    )
    return f"{name}{{{rendered_labels}}} {value}"


def _escape_label_value(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')
