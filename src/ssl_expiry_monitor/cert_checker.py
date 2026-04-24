# SPDX-License-Identifier: Apache-2.0
"""Inspect TLS certificates for expiry and weak-protocol flags."""

from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from ssl_expiry_monitor.config import HostConfig

_NOT_AFTER_FORMAT = "%b %d %H:%M:%S %Y %Z"
_MIN_STRONG_TLS = "TLSv1.2"


class CertCheckError(Exception):
    """Raised when the cert cannot be fetched or parsed."""


@dataclass(frozen=True)
class CertInfo:
    hostname: str
    port: int
    sni: str
    not_after: datetime
    days_to_expiry: int
    tls_version: str
    weak_tls: bool


def check_host(
    host: HostConfig,
    timeout_seconds: int,
    *,
    now: datetime | None = None,
) -> CertInfo:
    context = ssl.create_default_context()
    current_time = now if now is not None else datetime.now(tz=UTC)

    try:
        with (
            socket.create_connection(
                (host.hostname, host.port), timeout=timeout_seconds
            ) as raw_sock,
            context.wrap_socket(raw_sock, server_hostname=host.sni) as tls_sock,
        ):
            peer_cert = tls_sock.getpeercert()
            tls_version = tls_sock.version() or ""
    except OSError as error:
        raise CertCheckError(f"connect/handshake failed: {error}") from error

    not_after = _parse_not_after(peer_cert)
    days = (not_after - current_time).days
    weak = _is_weak_tls(tls_version)
    return CertInfo(
        hostname=host.hostname,
        port=host.port,
        sni=host.sni,
        not_after=not_after,
        days_to_expiry=days,
        tls_version=tls_version,
        weak_tls=weak,
    )


def _parse_not_after(peer_cert: dict[str, Any] | None) -> datetime:
    if not peer_cert or "notAfter" not in peer_cert:
        raise CertCheckError("peer certificate missing notAfter")
    not_after_str = peer_cert["notAfter"]
    try:
        parsed = datetime.strptime(not_after_str, _NOT_AFTER_FORMAT)
    except ValueError as error:
        raise CertCheckError(f"cannot parse notAfter={not_after_str!r}: {error}") from error
    return parsed.replace(tzinfo=UTC)


def _is_weak_tls(version: str) -> bool:
    if not version:
        return False
    if version.startswith("SSLv"):
        return True

    parsed = _parse_tls_version(version)
    minimum = _parse_tls_version(_MIN_STRONG_TLS)
    if parsed is None or minimum is None:
        return False
    return parsed < minimum


def _parse_tls_version(version: str) -> tuple[int, int] | None:
    if not version.startswith("TLSv"):
        return None

    parts = version.removeprefix("TLSv").split(".", maxsplit=1)
    try:
        major = int(parts[0])
        minor = int(parts[1]) if len(parts) == 2 else 0
    except ValueError:
        return None
    return major, minor
