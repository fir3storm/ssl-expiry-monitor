from __future__ import annotations

from datetime import UTC, datetime

import pytest

from ssl_expiry_monitor import alerter
from ssl_expiry_monitor.alerter import Alert, AlertError, build_message, send_alert
from ssl_expiry_monitor.cert_checker import CertInfo
from ssl_expiry_monitor.config import SmtpConfig


def _make_alert(days: int = 7, weak_tls: bool = False) -> Alert:
    info = CertInfo(
        hostname="example.com",
        port=443,
        sni="example.com",
        not_after=datetime(2026, 5, 1, 12, 0, 0, tzinfo=UTC),
        days_to_expiry=days,
        tls_version="TLSv1.3",
        weak_tls=weak_tls,
    )
    return Alert(info=info, threshold=7)


def _make_smtp() -> SmtpConfig:
    return SmtpConfig(
        host="smtp.example.com",
        port=587,
        starttls=True,
        username_env="SMTP_U",
        password_env="SMTP_P",
        from_addr="alerts@example.com",
        to_addrs=["sre@example.com", "oncall@example.com"],
    )


def test_build_message_subject_contains_hostname_and_days() -> None:
    message = build_message(_make_alert(days=3), _make_smtp())

    assert "example.com" in message["Subject"]
    assert "3 days" in message["Subject"]


def test_build_message_body_includes_threshold_and_notafter() -> None:
    message = build_message(_make_alert(days=7), _make_smtp())

    body = message.get_content()
    assert "Host: example.com:443" in body
    assert "threshold: 7" in body
    assert "2026-05-01" in body


def test_build_message_notes_weak_tls_when_applicable() -> None:
    message = build_message(_make_alert(weak_tls=True), _make_smtp())

    assert "weak TLS negotiated: yes" in message.get_content()


class FakeSmtpClient:
    def __init__(self) -> None:
        self.conversation: list[str] = []

    def __enter__(self) -> FakeSmtpClient:
        return self

    def __exit__(self, *_: object) -> bool:
        self.conversation.append("quit")
        return False

    def starttls(self) -> None:
        self.conversation.append("starttls")

    def login(self, username: str, password: str) -> None:
        self.conversation.append(f"login:{username}:{password}")

    def send_message(self, message: object) -> None:  # noqa: ARG002
        self.conversation.append("send_message")


def test_send_alert_runs_starttls_login_send_in_order(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    smtp_cfg = _make_smtp()
    monkeypatch.setenv("SMTP_U", "user")
    monkeypatch.setenv("SMTP_P", "pass")
    client = FakeSmtpClient()

    def fake_smtp(host: str, port: int) -> FakeSmtpClient:
        client.conversation.append(f"connect:{host}:{port}")
        return client

    monkeypatch.setattr(alerter.smtplib, "SMTP", fake_smtp)

    send_alert(_make_alert(), smtp_cfg)

    assert client.conversation == [
        "connect:smtp.example.com:587",
        "starttls",
        "login:user:pass",
        "send_message",
        "quit",
    ]


def test_send_alert_skips_starttls_when_disabled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    smtp_cfg = SmtpConfig(
        host="smtp.example.com",
        port=25,
        starttls=False,
        username_env="SMTP_U",
        password_env="SMTP_P",
        from_addr="alerts@example.com",
        to_addrs=["sre@example.com"],
    )
    monkeypatch.setenv("SMTP_U", "u")
    monkeypatch.setenv("SMTP_P", "p")
    client = FakeSmtpClient()
    monkeypatch.setattr(alerter.smtplib, "SMTP", lambda *a, **k: client)

    send_alert(_make_alert(), smtp_cfg)

    assert "starttls" not in client.conversation


def test_send_alert_raises_when_env_vars_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    smtp_cfg = _make_smtp()
    monkeypatch.delenv("SMTP_U", raising=False)
    monkeypatch.delenv("SMTP_P", raising=False)

    with pytest.raises(AlertError, match="credentials missing"):
        send_alert(_make_alert(), smtp_cfg)
