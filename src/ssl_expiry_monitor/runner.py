# SPDX-License-Identifier: Apache-2.0
"""Iterate hosts, check certs, trigger alerts."""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from pathlib import Path

from ssl_expiry_monitor.alerter import Alert, AlertError, send_alert
from ssl_expiry_monitor.cert_checker import CertCheckError, CertInfo, check_host
from ssl_expiry_monitor.config import Config, HostConfig
from ssl_expiry_monitor.state import AlertState
from ssl_expiry_monitor.webhook import WebhookError, send_webhook


@dataclass
class HostError:
    host: HostConfig
    message: str


@dataclass
class RunResult:
    infos: list[CertInfo] = field(default_factory=list)
    errors: list[HostError] = field(default_factory=list)
    alerts: list[Alert] = field(default_factory=list)
    lowest_threshold: int | None = None


def run_once(
    config: Config,
    *,
    dry_run: bool = False,
    alert_threshold_override: int | None = None,
    state_file: Path | str | None = None,
) -> RunResult:
    if alert_threshold_override is not None:
        thresholds = [alert_threshold_override]
    else:
        thresholds = config.general.thresholds_days

    result = RunResult(lowest_threshold=min(thresholds))
    state_path = state_file if state_file is not None else config.general.state_file
    state = AlertState.load(state_path) if state_path is not None else None
    state_changed = False

    for host, info, error_message in _check_hosts(config):
        if error_message is not None:
            result.errors.append(HostError(host=host, message=error_message))
            continue
        if info is None:
            result.errors.append(HostError(host=host, message="check failed without result"))
            continue
        result.infos.append(info)

        triggered = _triggered_threshold(info.days_to_expiry, thresholds)
        if triggered is not None:
            not_after_iso = info.not_after.isoformat()
            if state is not None and not state.should_send(
                info.hostname,
                info.port,
                info.sni,
                triggered,
                not_after_iso,
            ):
                continue

            alert = Alert(info=info, threshold=triggered)
            if not dry_run:
                sent = _send_alert_channels(alert, config, result)
                alert = replace(alert, sent=sent)
                if alert.sent and state is not None:
                    state.mark_sent(
                        info.hostname,
                        info.port,
                        info.sni,
                        triggered,
                        not_after_iso,
                    )
                    state_changed = True
            result.alerts.append(alert)

    if state is not None and state_path is not None and state_changed:
        try:
            state.save(state_path)
        except OSError as error:
            result.errors.append(
                HostError(host=config.hosts[0], message=f"state save failed: {error}")
            )

    return result


def _check_hosts(config: Config) -> list[tuple[HostConfig, CertInfo | None, str | None]]:
    if config.general.concurrent_checks <= 1 or len(config.hosts) <= 1:
        return [_check_one_host(host, config) for host in config.hosts]

    results: list[tuple[HostConfig, CertInfo | None, str | None] | None] = [None] * len(
        config.hosts
    )
    max_workers = min(config.general.concurrent_checks, len(config.hosts))
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_by_index = {
            executor.submit(_check_one_host, host, config): index
            for index, host in enumerate(config.hosts)
        }
        for future, index in future_by_index.items():
            results[index] = future.result()

    return [result for result in results if result is not None]


def _check_one_host(
    host: HostConfig,
    config: Config,
) -> tuple[HostConfig, CertInfo | None, str | None]:
    try:
        return host, _check_host_with_retries(host, config), None
    except CertCheckError as error:
        return host, None, str(error)
    except Exception as error:
        return host, None, f"unexpected check failure: {error}"


def _check_host_with_retries(host: HostConfig, config: Config) -> CertInfo:
    attempts = config.general.retry_attempts
    last_error: CertCheckError | None = None
    for attempt in range(attempts):
        try:
            return check_host(host, config.general.timeout_seconds)
        except CertCheckError as error:
            last_error = error
            if attempt < attempts - 1 and config.general.retry_delay_seconds > 0:
                time.sleep(config.general.retry_delay_seconds)

    if last_error is None:
        raise CertCheckError("check failed")
    raise last_error


def _send_alert_channels(alert: Alert, config: Config, result: RunResult) -> bool:
    configured_channels = 0
    failed_channels = 0
    if config.smtp is not None:
        configured_channels += 1
        try:
            send_alert(alert, config.smtp)
        except AlertError as error:
            failed_channels += 1
            result.errors.append(HostError(host=_host_for_alert(alert), message=str(error)))

    if config.webhook is not None:
        configured_channels += 1
        try:
            send_webhook(alert, config.webhook)
        except WebhookError as error:
            failed_channels += 1
            result.errors.append(HostError(host=_host_for_alert(alert), message=str(error)))

    return configured_channels > 0 and failed_channels == 0


def _host_for_alert(alert: Alert) -> HostConfig:
    return HostConfig(
        hostname=alert.info.hostname,
        port=alert.info.port,
        sni=alert.info.sni,
    )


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
