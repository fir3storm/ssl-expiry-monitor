from __future__ import annotations

from datetime import UTC, datetime

import pytest

from ssl_expiry_monitor import runner
from ssl_expiry_monitor.cert_checker import CertCheckError, CertInfo
from ssl_expiry_monitor.config import (
    Config,
    GeneralConfig,
    HostConfig,
    SmtpConfig,
)
from ssl_expiry_monitor.runner import overall_exit_code, run_once


def _make_config(thresholds: list[int] | None = None) -> Config:
    return Config(
        general=GeneralConfig(
            thresholds_days=thresholds if thresholds is not None else [30, 14, 7, 1],
            timeout_seconds=10,
        ),
        hosts=[
            HostConfig(hostname="fine.example.com", port=443, sni="fine.example.com"),
            HostConfig(hostname="urgent.example.com", port=443, sni="urgent.example.com"),
        ],
        smtp=SmtpConfig(
            host="smtp.example.com",
            port=587,
            starttls=True,
            username_env="SMTP_U",
            password_env="SMTP_P",
            from_addr="alerts@example.com",
            to_addrs=["sre@example.com"],
        ),
    )


def _make_info(hostname: str, days: int) -> CertInfo:
    return CertInfo(
        hostname=hostname,
        port=443,
        sni=hostname,
        not_after=datetime(2026, 5, 1, tzinfo=UTC),
        days_to_expiry=days,
        tls_version="TLSv1.3",
        weak_tls=False,
    )


def test_run_once_collects_infos_and_triggers_alerts_for_under_threshold(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    infos_by_host = {
        "fine.example.com": _make_info("fine.example.com", days=100),
        "urgent.example.com": _make_info("urgent.example.com", days=5),
    }

    def fake_check(host: HostConfig, timeout: int) -> CertInfo:  # noqa: ARG001
        return infos_by_host[host.hostname]

    sent: list[tuple[str, int]] = []

    def fake_send(alert: object, smtp: object) -> None:  # noqa: ARG001
        sent.append((alert.info.hostname, alert.threshold))  # type: ignore[attr-defined]

    monkeypatch.setattr(runner, "check_host", fake_check)
    monkeypatch.setattr(runner, "send_alert", fake_send)

    result = run_once(_make_config())

    assert len(result.infos) == 2
    assert len(result.alerts) == 1
    assert result.lowest_threshold == 1
    assert result.alerts[0].info.hostname == "urgent.example.com"
    assert result.alerts[0].threshold == 7
    assert sent == [("urgent.example.com", 7)]


def test_run_once_dry_run_does_not_send(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        runner,
        "check_host",
        lambda host, timeout: _make_info(host.hostname, days=5),  # noqa: ARG005
    )

    sent: list[object] = []

    def fake_send(alert: object, smtp: object) -> None:
        sent.append(alert)

    monkeypatch.setattr(runner, "send_alert", fake_send)

    result = run_once(_make_config(), dry_run=True)

    assert len(result.alerts) == 2
    assert sent == []


def test_run_once_captures_check_errors_without_aborting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_check(host: HostConfig, timeout: int) -> CertInfo:  # noqa: ARG001
        if host.hostname == "fine.example.com":
            return _make_info("fine.example.com", days=60)
        raise CertCheckError("handshake failed")

    monkeypatch.setattr(runner, "check_host", fake_check)
    monkeypatch.setattr(runner, "send_alert", lambda *a, **k: None)

    result = run_once(_make_config())

    assert len(result.infos) == 1
    assert len(result.errors) == 1
    assert "handshake" in result.errors[0].message


def test_alert_threshold_override_respected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        runner,
        "check_host",
        lambda host, timeout: _make_info(host.hostname, days=50),  # noqa: ARG005
    )
    monkeypatch.setattr(runner, "send_alert", lambda *a, **k: None)

    result = run_once(_make_config(), alert_threshold_override=60, dry_run=True)

    assert len(result.alerts) == 2
    assert result.lowest_threshold == 60


def test_overall_exit_code_matrix() -> None:
    config = _make_config()
    healthy = runner.RunResult(infos=[_make_info("h.example.com", days=100)])
    expiring = runner.RunResult(infos=[_make_info("h.example.com", days=1)])
    broken = runner.RunResult(errors=[runner.HostError(host=config.hosts[0], message="boom")])

    assert overall_exit_code(healthy, lowest_threshold=1) == 0
    assert overall_exit_code(expiring, lowest_threshold=1) == 1
    assert overall_exit_code(broken, lowest_threshold=1) == 2
