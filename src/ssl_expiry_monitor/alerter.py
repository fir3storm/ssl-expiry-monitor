# SPDX-License-Identifier: Apache-2.0
"""Compose and send SMTP alert emails."""

from __future__ import annotations

import os
import smtplib
from dataclasses import dataclass
from email.message import EmailMessage

from ssl_expiry_monitor.cert_checker import CertInfo
from ssl_expiry_monitor.config import SmtpConfig


class AlertError(Exception):
    """Raised when SMTP credentials are missing or sending fails."""


@dataclass(frozen=True)
class Alert:
    info: CertInfo
    threshold: int
    sent: bool = False


def build_message(alert: Alert, smtp_cfg: SmtpConfig) -> EmailMessage:
    message = EmailMessage()
    message["Subject"] = (
        f"[ssl-expiry-monitor] {alert.info.hostname} expires in {alert.info.days_to_expiry} days"
    )
    message["From"] = smtp_cfg.from_addr
    message["To"] = ", ".join(smtp_cfg.to_addrs)
    message.set_content(_format_body(alert))
    return message


def _format_body(alert: Alert) -> str:
    info = alert.info
    weak_line = "  weak TLS negotiated: yes\n" if info.weak_tls else ""
    return (
        f"Host: {info.hostname}:{info.port}\n"
        f"SNI: {info.sni}\n"
        f"Days remaining: {info.days_to_expiry} (threshold: {alert.threshold})\n"
        f"notAfter: {info.not_after.isoformat()}\n"
        f"TLS version: {info.tls_version}\n"
        f"{weak_line}"
        f"\n"
        f"This is an automated notice from ssl-expiry-monitor.\n"
    )


def send_alert(alert: Alert, smtp_cfg: SmtpConfig) -> None:
    username = os.environ.get(smtp_cfg.username_env)
    password = os.environ.get(smtp_cfg.password_env)
    if not username or not password:
        raise AlertError(
            f"SMTP credentials missing: set env vars {smtp_cfg.username_env} "
            f"and {smtp_cfg.password_env}"
        )

    message = build_message(alert, smtp_cfg)

    try:
        with smtplib.SMTP(smtp_cfg.host, smtp_cfg.port) as client:
            if smtp_cfg.starttls:
                client.starttls()
            client.login(username, password)
            client.send_message(message)
    except (smtplib.SMTPException, OSError) as error:
        raise AlertError(f"SMTP send failed: {error}") from error
