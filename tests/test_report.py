from __future__ import annotations

import json
from datetime import UTC, datetime

from ssl_expiry_monitor.alerter import Alert
from ssl_expiry_monitor.cert_checker import CertInfo
from ssl_expiry_monitor.config import HostConfig
from ssl_expiry_monitor.report import format_json, format_text
from ssl_expiry_monitor.runner import HostError, RunResult


def _sample_result() -> RunResult:
    info_ok = CertInfo(
        hostname="ok.example.com",
        port=443,
        sni="ok.example.com",
        not_after=datetime(2026, 6, 1, tzinfo=UTC),
        days_to_expiry=40,
        tls_version="TLSv1.3",
        weak_tls=False,
        issuer={"commonName": "Example CA"},
        subject={"commonName": "ok.example.com"},
        serial_number="00A1B2",
        san_dns_names=("ok.example.com", "www.ok.example.com"),
        hostname_matches=True,
    )
    info_urgent = CertInfo(
        hostname="urgent.example.com",
        port=443,
        sni="urgent.example.com",
        not_after=datetime(2026, 4, 25, tzinfo=UTC),
        days_to_expiry=3,
        tls_version="TLSv1.3",
        weak_tls=False,
    )
    error = HostError(
        host=HostConfig(hostname="broken.example.com", port=443, sni="broken.example.com"),
        message="connection refused",
    )
    alert = Alert(info=info_urgent, threshold=7, sent=True)
    return RunResult(infos=[info_ok, info_urgent], errors=[error], alerts=[alert])


def test_format_text_covers_infos_errors_and_alerts() -> None:
    text = format_text(_sample_result(), dry_run=False)

    assert "ok.example.com:443" in text
    assert "40 days" in text
    assert "urgent.example.com" in text
    assert "ERROR: connection refused" in text
    assert "alert sent" in text


def test_format_text_includes_certificate_metadata() -> None:
    text = format_text(_sample_result(), dry_run=False)

    assert "issuer Example CA" in text
    assert "subject ok.example.com" in text
    assert "SAN ok.example.com,www.ok.example.com" in text
    assert "hostname match yes" in text


def test_format_text_dry_run_uses_would_send_phrase() -> None:
    text = format_text(_sample_result(), dry_run=True)

    assert "alert would send" in text
    assert "alert sent" not in text


def test_format_text_reports_failed_alert_delivery() -> None:
    result = _sample_result()
    result.alerts[0] = Alert(info=result.alerts[0].info, threshold=7, sent=False)

    text = format_text(result, dry_run=False)

    assert "alert failed" in text
    assert "alert sent" not in text


def test_format_json_is_valid_and_includes_all_sections() -> None:
    text = format_json(_sample_result(), dry_run=True)
    payload = json.loads(text)

    assert {entry["hostname"] for entry in payload["hosts"]} == {
        "ok.example.com",
        "urgent.example.com",
    }
    assert payload["errors"][0]["hostname"] == "broken.example.com"
    assert payload["alerts"][0]["sent"] is False
    assert payload["hosts"][0]["issuer"] == {"commonName": "Example CA"}
    assert payload["hosts"][0]["subject"] == {"commonName": "ok.example.com"}
    assert payload["hosts"][0]["serial_number"] == "00A1B2"
    assert payload["hosts"][0]["san_dns_names"] == [
        "ok.example.com",
        "www.ok.example.com",
    ]
    assert payload["hosts"][0]["hostname_matches"] is True


def test_format_json_marks_sent_true_when_not_dry_run() -> None:
    text = format_json(_sample_result(), dry_run=False)
    payload = json.loads(text)

    assert payload["alerts"][0]["sent"] is True


def test_format_json_marks_failed_alert_false_when_not_dry_run() -> None:
    result = _sample_result()
    result.alerts[0] = Alert(info=result.alerts[0].info, threshold=7, sent=False)

    text = format_json(result, dry_run=False)
    payload = json.loads(text)

    assert payload["alerts"][0]["sent"] is False
