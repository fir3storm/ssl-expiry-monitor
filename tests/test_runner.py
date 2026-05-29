from __future__ import annotations

import threading
from datetime import UTC, datetime
from pathlib import Path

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
from ssl_expiry_monitor.state import AlertState
from ssl_expiry_monitor.webhook import WebhookConfig, WebhookError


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


def _make_webhook_config(thresholds: list[int] | None = None) -> Config:
    return Config(
        general=GeneralConfig(
            thresholds_days=thresholds if thresholds is not None else [30, 14, 7, 1],
            timeout_seconds=10,
        ),
        hosts=[HostConfig(hostname="urgent.example.com", port=443, sni="urgent.example.com")],
        smtp=None,
        webhook=WebhookConfig(url_env="WEBHOOK_URL", timeout_seconds=5),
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


def test_run_once_retries_transient_check_failures(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = 0

    def fake_check(host: HostConfig, timeout: int) -> CertInfo:  # noqa: ARG001
        nonlocal calls
        calls += 1
        if calls == 1:
            raise CertCheckError("temporary timeout")
        return _make_info(host.hostname, days=100)

    config = _make_config()
    config = Config(
        general=GeneralConfig(
            thresholds_days=config.general.thresholds_days,
            timeout_seconds=config.general.timeout_seconds,
            retry_attempts=2,
            retry_delay_seconds=0,
        ),
        hosts=[config.hosts[0]],
        smtp=config.smtp,
    )
    monkeypatch.setattr(runner, "check_host", fake_check)

    result = run_once(config, dry_run=True)

    assert len(result.infos) == 1
    assert calls == 2


def test_run_once_skips_duplicate_alerts_from_state_file(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    state_path = tmp_path / "state.json"
    info = _make_info("urgent.example.com", days=5)
    state = AlertState.load(state_path)
    state.mark_sent(info.hostname, info.port, info.sni, 7, info.not_after.isoformat())
    state.save(state_path)

    monkeypatch.setattr(runner, "check_host", lambda host, timeout: info)  # noqa: ARG005
    sent: list[object] = []
    monkeypatch.setattr(runner, "send_alert", lambda alert, smtp: sent.append(alert))

    result = run_once(_make_webhook_config(), state_file=state_path)

    assert result.alerts == []
    assert sent == []


def test_run_once_sends_webhook_alerts(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        runner,
        "check_host",
        lambda host, timeout: _make_info(host.hostname, days=5),  # noqa: ARG005
    )
    webhook_alerts: list[str] = []
    monkeypatch.setattr(
        runner,
        "send_webhook",
        lambda alert, webhook: webhook_alerts.append(alert.info.hostname),
        raising=False,
    )

    result = run_once(_make_webhook_config())

    assert len(result.alerts) == 1
    assert webhook_alerts == ["urgent.example.com"]


def test_run_once_does_not_dedup_when_one_alert_channel_fails(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    state_path = tmp_path / "state.json"
    info = _make_info("urgent.example.com", days=5)
    config = Config(
        general=GeneralConfig(
            thresholds_days=[30, 14, 7, 1],
            timeout_seconds=10,
        ),
        hosts=[HostConfig(hostname="urgent.example.com", port=443, sni="urgent.example.com")],
        smtp=_make_config().smtp,
        webhook=WebhookConfig(url_env="WEBHOOK_URL", timeout_seconds=5),
    )

    monkeypatch.setattr(runner, "check_host", lambda host, timeout: info)  # noqa: ARG005
    monkeypatch.setattr(runner, "send_alert", lambda alert, smtp: None)

    def fail_webhook(alert: object, webhook: object) -> None:  # noqa: ARG001
        raise WebhookError("webhook down")

    monkeypatch.setattr(runner, "send_webhook", fail_webhook)

    result = run_once(config, state_file=state_path)
    state = AlertState.load(state_path)

    assert len(result.alerts) == 1
    assert result.alerts[0].sent is False
    assert len(result.errors) == 1
    assert state.should_send(info.hostname, info.port, info.sni, 7, info.not_after.isoformat())


def test_run_once_marks_alert_sent_only_after_all_channels_succeed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = _make_webhook_config()
    monkeypatch.setattr(
        runner,
        "check_host",
        lambda host, timeout: _make_info(host.hostname, days=5),  # noqa: ARG005
    )
    monkeypatch.setattr(runner, "send_webhook", lambda alert, webhook: None)

    result = run_once(config)

    assert result.alerts[0].sent is True


def test_run_once_reports_state_save_failures(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(
        runner,
        "check_host",
        lambda host, timeout: _make_info(host.hostname, days=5),  # noqa: ARG005
    )
    monkeypatch.setattr(runner, "send_webhook", lambda alert, webhook: None)
    monkeypatch.setattr(
        runner.AlertState,
        "save",
        lambda self, path: (_ for _ in ()).throw(OSError("no permission")),
    )

    result = run_once(_make_webhook_config(), state_file=tmp_path / "state.json")

    assert len(result.errors) == 1
    assert "state save failed" in result.errors[0].message


def test_run_once_checks_hosts_concurrently_when_configured(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    barrier = threading.Barrier(2, timeout=1)
    seen: list[str] = []

    def fake_check(host: HostConfig, timeout: int) -> CertInfo:  # noqa: ARG001
        seen.append(host.hostname)
        barrier.wait()
        return _make_info(host.hostname, days=100)

    config = _make_config()
    config = Config(
        general=GeneralConfig(
            thresholds_days=config.general.thresholds_days,
            timeout_seconds=config.general.timeout_seconds,
            concurrent_checks=2,
        ),
        hosts=config.hosts,
        smtp=config.smtp,
    )
    monkeypatch.setattr(runner, "check_host", fake_check)

    result = run_once(config, dry_run=True)

    assert [info.hostname for info in result.infos] == [
        "fine.example.com",
        "urgent.example.com",
    ]
    assert set(seen) == {"fine.example.com", "urgent.example.com"}


def test_overall_exit_code_matrix() -> None:
    config = _make_config()
    healthy = runner.RunResult(infos=[_make_info("h.example.com", days=100)])
    expiring = runner.RunResult(infos=[_make_info("h.example.com", days=1)])
    broken = runner.RunResult(errors=[runner.HostError(host=config.hosts[0], message="boom")])

    assert overall_exit_code(healthy, lowest_threshold=1) == 0
    assert overall_exit_code(expiring, lowest_threshold=1) == 1
    assert overall_exit_code(broken, lowest_threshold=1) == 2
