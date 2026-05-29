from __future__ import annotations

from datetime import UTC, datetime

from ssl_expiry_monitor.alerter import Alert
from ssl_expiry_monitor.cert_checker import CertInfo
from ssl_expiry_monitor.config import HostConfig
from ssl_expiry_monitor.prometheus import format_prometheus
from ssl_expiry_monitor.runner import HostError, RunResult


def _info(
    hostname: str = "example.com",
    *,
    sni: str = "example.com",
    weak_tls: bool = False,
    tls_version: str = "TLSv1.3",
) -> CertInfo:
    return CertInfo(
        hostname=hostname,
        port=443,
        sni=sni,
        not_after=datetime(2026, 6, 1, 12, 0, tzinfo=UTC),
        days_to_expiry=3,
        tls_version=tls_version,
        weak_tls=weak_tls,
    )


def test_format_prometheus_includes_core_metric_names_and_types() -> None:
    text = format_prometheus(RunResult(infos=[_info()]))

    assert "# HELP ssl_expiry_days" in text
    assert "# TYPE ssl_expiry_days gauge" in text
    assert "# HELP ssl_expiry_timestamp_seconds" in text
    assert "# TYPE ssl_expiry_timestamp_seconds gauge" in text
    assert "# HELP ssl_tls_weak" in text
    assert "# TYPE ssl_tls_weak gauge" in text
    assert "# HELP ssl_check_error" in text
    assert "# TYPE ssl_check_error gauge" in text
    assert "# HELP ssl_alert_triggered" in text
    assert "# TYPE ssl_alert_triggered gauge" in text


def test_format_prometheus_formats_certificate_metrics_and_timestamp() -> None:
    text = format_prometheus(RunResult(infos=[_info()]))

    labels = '{hostname="example.com",port="443",sni="example.com"}'
    assert f"ssl_expiry_days{labels} 3" in text
    assert f"ssl_expiry_timestamp_seconds{labels} 1780315200" in text
    assert (
        'ssl_tls_weak{hostname="example.com",port="443",sni="example.com",tls_version="TLSv1.3"} 0'
    ) in text


def test_format_prometheus_escapes_label_values() -> None:
    text = format_prometheus(
        RunResult(
            infos=[
                _info(
                    hostname='quote"slash\\newline\n.example',
                    sni='sni"\\\nvalue',
                    weak_tls=True,
                    tls_version='TLS"v\\1\n0',
                )
            ]
        )
    )

    assert (
        'ssl_tls_weak{hostname="quote\\"slash\\\\newline\\n.example",port="443",'
        'sni="sni\\"\\\\\\nvalue",tls_version="TLS\\"v\\\\1\\n0"} 1'
    ) in text


def test_format_prometheus_formats_check_errors() -> None:
    result = RunResult(
        errors=[
            HostError(
                host=HostConfig(hostname="broken.example.com", port=8443, sni="ignored"),
                message="connection refused",
            )
        ]
    )

    text = format_prometheus(result)

    assert 'ssl_check_error{hostname="broken.example.com",port="8443"} 1' in text


def test_format_prometheus_formats_alerts_and_dry_run_sent_label() -> None:
    alert = Alert(info=_info(hostname="urgent.example.com"), threshold=7, sent=True)

    sent_text = format_prometheus(RunResult(alerts=[alert]), dry_run=False)
    dry_run_text = format_prometheus(RunResult(alerts=[alert]), dry_run=True)

    assert (
        'ssl_alert_triggered{hostname="urgent.example.com",port="443",'
        'threshold_days="7",sent="true"} 1'
    ) in sent_text
    assert (
        'ssl_alert_triggered{hostname="urgent.example.com",port="443",'
        'threshold_days="7",sent="false"} 1'
    ) in dry_run_text
