# SPDX-License-Identifier: Apache-2.0
"""Human and machine-readable formatting of run results."""

from __future__ import annotations

import json

from ssl_expiry_monitor.runner import RunResult


def format_text(result: RunResult, dry_run: bool = False) -> str:
    lines: list[str] = []
    for info in result.infos:
        suffix = " [WEAK TLS]" if info.weak_tls else ""
        lines.append(
            f"{info.hostname}:{info.port}  "
            f"{info.days_to_expiry} days  "
            f"expires {info.not_after.isoformat()}  "
            f"({info.tls_version}){suffix}"
        )
    for error in result.errors:
        lines.append(f"{error.host.hostname}:{error.host.port}  ERROR: {error.message}")
    for alert in result.alerts:
        verb = "would send" if dry_run else "sent"
        lines.append(
            f"alert {verb}: {alert.info.hostname}:{alert.info.port} "
            f"(threshold={alert.threshold} days)"
        )
    return "\n".join(lines)


def format_json(result: RunResult, dry_run: bool = False) -> str:
    payload = {
        "hosts": [
            {
                "hostname": info.hostname,
                "port": info.port,
                "sni": info.sni,
                "days_to_expiry": info.days_to_expiry,
                "not_after": info.not_after.isoformat(),
                "tls_version": info.tls_version,
                "weak_tls": info.weak_tls,
            }
            for info in result.infos
        ],
        "errors": [
            {
                "hostname": error.host.hostname,
                "port": error.host.port,
                "message": error.message,
            }
            for error in result.errors
        ],
        "alerts": [
            {
                "hostname": alert.info.hostname,
                "port": alert.info.port,
                "threshold_days": alert.threshold,
                "days_to_expiry": alert.info.days_to_expiry,
                "sent": not dry_run,
            }
            for alert in result.alerts
        ],
    }
    return json.dumps(payload, indent=2)
