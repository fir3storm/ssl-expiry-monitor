# SPDX-License-Identifier: Apache-2.0
"""Human and machine-readable formatting of run results."""

from __future__ import annotations

import json

from ssl_expiry_monitor.cert_checker import CertInfo
from ssl_expiry_monitor.runner import RunResult


def format_text(result: RunResult, dry_run: bool = False) -> str:
    lines: list[str] = []
    for info in result.infos:
        suffix = " [WEAK TLS]" if info.weak_tls else ""
        lines.append(
            f"{info.hostname}:{info.port}  "
            f"{info.days_to_expiry} days  "
            f"expires {info.not_after.isoformat()}  "
            f"({info.tls_version}){suffix}{_metadata_suffix(info)}"
        )
    for error in result.errors:
        lines.append(f"{error.host.hostname}:{error.host.port}  ERROR: {error.message}")
    for alert in result.alerts:
        if dry_run:
            verb = "would send"
        elif alert.sent:
            verb = "sent"
        else:
            verb = "failed"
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
                "issuer": info.issuer,
                "subject": info.subject,
                "serial_number": info.serial_number,
                "san_dns_names": list(info.san_dns_names),
                "hostname_matches": info.hostname_matches,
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
                "sent": False if dry_run else alert.sent,
            }
            for alert in result.alerts
        ],
    }
    return json.dumps(payload, indent=2)


def _metadata_suffix(info: CertInfo) -> str:
    parts: list[str] = []
    issuer_name = info.issuer.get("commonName")
    if issuer_name:
        parts.append(f"issuer {issuer_name}")

    subject_name = info.subject.get("commonName")
    if subject_name:
        parts.append(f"subject {subject_name}")

    if info.san_dns_names:
        parts.append(f"SAN {','.join(info.san_dns_names)}")

    if info.serial_number:
        parts.append(f"serial {info.serial_number}")

    if (
        info.issuer
        or info.subject
        or info.san_dns_names
        or info.serial_number
        or info.hostname_matches
    ):
        parts.append(f"hostname match {'yes' if info.hostname_matches else 'no'}")

    if not parts:
        return ""
    return "  " + "  ".join(parts)
