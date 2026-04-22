# SPDX-License-Identifier: Apache-2.0
"""Iterate hosts, check certs, trigger alerts."""

from __future__ import annotations

from dataclasses import dataclass, field

from ssl_expiry_monitor.alerter import Alert, AlertError, send_alert
from ssl_expiry_monitor.cert_checker import CertCheckError, CertInfo, check_host
from ssl_expiry_monitor.config import Config, HostConfig


@dataclass
class HostError:
    host: HostConfig
    message: str


@dataclass
class RunResult:
    infos: list[CertInfo] = field(default_factory=list)
    errors: list[HostError] = field(default_factory=list)
    alerts: list[Alert] = field(default_factory=list)


def run_once(
    config: Config,
    *,
    dry_run: bool = False,
    alert_threshold_override: int | None = None,
) -> RunResult:
    result = RunResult()

    if alert_threshold_override is not None:
        thresholds = [alert_threshold_override]
    else:
        thresholds = config.general.thresholds_days

    lowest_threshold = min(thresholds)

    for host in config.hosts:
        try:
            info = check_host(host, config.general.timeout_seconds)
        except CertCheckError as error:
            result.errors.append(HostError(host=host, message=str(error)))
            continue
        result.infos.append(info)

        triggered = _triggered_threshold(info.days_to_expiry, thresholds)
        if triggered is not None:
            alert = Alert(info=info, threshold=triggered)
            result.alerts.append(alert)
            if not dry_run:
                try:
                    send_alert(alert, config.smtp)
                except AlertError as error:
                    result.errors.append(HostError(host=host, message=str(error)))

    result.lowest_threshold = lowest_threshold  # type: ignore[attr-defined]
    return result


def _triggered_threshold(days_remaining: int, thresholds: list[int]) -> int | None:
    # Thresholds are sorted descending in config. The *tightest* (smallest)
    # matching threshold wins so the alert subject line reflects severity.
    matches = [threshold for threshold in thresholds if days_remaining <= threshold]
    return min(matches) if matches else None


def overall_exit_code(result: RunResult, lowest_threshold: int) -> int:
    if result.errors:
        return 2
    under_threshold = any(info.days_to_expiry <= lowest_threshold for info in result.infos)
    return 1 if under_threshold else 0
