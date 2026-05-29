from __future__ import annotations

import json
from datetime import UTC, datetime
from urllib.error import HTTPError, URLError

import pytest

from ssl_expiry_monitor.alerter import Alert
from ssl_expiry_monitor.cert_checker import CertInfo
from ssl_expiry_monitor.webhook import (
    WebhookConfig,
    WebhookError,
    build_payload,
    send_webhook,
)


def _make_alert(days: int = 5, weak_tls: bool = False) -> Alert:
    info = CertInfo(
        hostname="example.com",
        port=443,
        sni="example.com",
        not_after=datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC),
        days_to_expiry=days,
        tls_version="TLSv1.3",
        weak_tls=weak_tls,
    )
    return Alert(info=info, threshold=7)


def test_build_payload_includes_generic_webhook_fields() -> None:
    payload = build_payload(_make_alert(days=3, weak_tls=True))

    assert payload == {
        "text": "[ssl-expiry-monitor] example.com expires in 3 days",
        "hostname": "example.com",
        "port": 443,
        "sni": "example.com",
        "days_to_expiry": 3,
        "threshold": 7,
        "not_after": "2026-06-01T12:00:00+00:00",
        "tls_version": "TLSv1.3",
        "weak_tls": True,
    }


class _FakeResponse:
    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *_: object) -> bool:
        return False


def test_send_webhook_posts_json_from_env_url(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("WEBHOOK_URL", "https://hooks.example.test/service")
    calls: list[tuple[object, int]] = []

    def fake_opener(request: object, *, timeout: int) -> _FakeResponse:
        calls.append((request, timeout))
        return _FakeResponse()

    send_webhook(
        _make_alert(),
        WebhookConfig(url_env="WEBHOOK_URL", timeout_seconds=4),
        opener=fake_opener,
    )

    request, timeout = calls[0]
    assert timeout == 4
    assert request.full_url == "https://hooks.example.test/service"
    assert request.method == "POST"
    assert request.get_header("Content-type") == "application/json"
    assert json.loads(request.data.decode("utf-8")) == build_payload(_make_alert())


def test_send_webhook_raises_when_url_env_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("WEBHOOK_URL", raising=False)

    with pytest.raises(WebhookError, match="WEBHOOK_URL"):
        send_webhook(_make_alert(), WebhookConfig(url_env="WEBHOOK_URL"))


@pytest.mark.parametrize(
    "error",
    [
        URLError("connection refused"),
        HTTPError("https://hooks.example.test/service", 500, "server error", {}, None),
    ],
)
def test_send_webhook_wraps_network_and_http_errors(
    monkeypatch: pytest.MonkeyPatch,
    error: Exception,
) -> None:
    monkeypatch.setenv("WEBHOOK_URL", "https://hooks.example.test/service")

    def failing_opener(request: object, *, timeout: int) -> _FakeResponse:  # noqa: ARG001
        raise error

    with pytest.raises(WebhookError, match="Webhook send failed"):
        send_webhook(
            _make_alert(),
            WebhookConfig(url_env="WEBHOOK_URL"),
            opener=failing_opener,
        )
