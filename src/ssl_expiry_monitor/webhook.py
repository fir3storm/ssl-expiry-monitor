# SPDX-License-Identifier: Apache-2.0
"""Compose and send generic incoming webhook alerts."""

from __future__ import annotations

import json
import os
import urllib.request
from dataclasses import dataclass
from typing import Protocol
from urllib.error import HTTPError, URLError

from ssl_expiry_monitor.alerter import Alert


class WebhookError(Exception):
    """Raised when webhook configuration is missing or sending fails."""


@dataclass(frozen=True)
class WebhookConfig:
    url_env: str
    timeout_seconds: int = 10


class _WebhookOpener(Protocol):
    def __call__(
        self,
        request: urllib.request.Request,
        *,
        timeout: int,
    ) -> object: ...


def build_payload(alert: Alert) -> dict[str, object]:
    info = alert.info
    return {
        "text": (f"[ssl-expiry-monitor] {info.hostname} expires in {info.days_to_expiry} days"),
        "hostname": info.hostname,
        "port": info.port,
        "sni": info.sni,
        "days_to_expiry": info.days_to_expiry,
        "threshold": alert.threshold,
        "not_after": info.not_after.isoformat(),
        "tls_version": info.tls_version,
        "weak_tls": info.weak_tls,
    }


def send_webhook(
    alert: Alert,
    webhook_cfg: WebhookConfig,
    *,
    opener: _WebhookOpener = urllib.request.urlopen,
) -> None:
    url = os.environ.get(webhook_cfg.url_env)
    if not url:
        raise WebhookError(f"Webhook URL missing: set env var {webhook_cfg.url_env}")

    payload = json.dumps(build_payload(alert)).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with opener(request, timeout=webhook_cfg.timeout_seconds):
            pass
    except HTTPError as error:
        raise WebhookError(f"Webhook send failed: HTTP {error.code} {error.reason}") from error
    except (URLError, OSError) as error:
        raise WebhookError(f"Webhook send failed: {error}") from error
