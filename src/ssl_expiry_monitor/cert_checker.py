# SPDX-License-Identifier: Apache-2.0
"""Inspect TLS certificates for expiry and weak-protocol flags."""

from __future__ import annotations

import socket
import ssl
import warnings
from dataclasses import dataclass, field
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
    issuer: dict[str, str] = field(default_factory=dict)
    subject: dict[str, str] = field(default_factory=dict)
    serial_number: str | None = None
    san_dns_names: tuple[str, ...] = ()
    hostname_matches: bool = False


def check_host(
    host: HostConfig,
    timeout_seconds: int,
    *,
    now: datetime | None = None,
) -> CertInfo:
    context = ssl.create_default_context()
    context.check_hostname = False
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
        issuer=_parse_name_attributes(peer_cert.get("issuer")),
        subject=_parse_name_attributes(peer_cert.get("subject")),
        serial_number=_parse_serial_number(peer_cert),
        san_dns_names=_parse_san_dns_names(peer_cert),
        hostname_matches=_hostname_matches(peer_cert, host.sni),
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


def _parse_name_attributes(raw_name: object) -> dict[str, str]:
    parsed: dict[str, str] = {}
    if not isinstance(raw_name, tuple):
        return parsed

    for relative_distinguished_name in raw_name:
        if not isinstance(relative_distinguished_name, tuple):
            continue
        for attribute in relative_distinguished_name:
            if not isinstance(attribute, tuple) or len(attribute) != 2:
                continue
            key, value = attribute
            if isinstance(key, str) and isinstance(value, str):
                parsed[key] = value
    return parsed


def _parse_serial_number(peer_cert: dict[str, Any]) -> str | None:
    serial_number = peer_cert.get("serialNumber")
    if isinstance(serial_number, str):
        return serial_number
    return None


def _parse_san_dns_names(peer_cert: dict[str, Any]) -> tuple[str, ...]:
    subject_alt_name = peer_cert.get("subjectAltName")
    if not isinstance(subject_alt_name, tuple):
        return ()

    dns_names: list[str] = []
    for entry in subject_alt_name:
        if not isinstance(entry, tuple) or len(entry) != 2:
            continue
        name_type, value = entry
        if name_type == "DNS" and isinstance(value, str):
            dns_names.append(value)
    return tuple(dns_names)


def _hostname_matches(peer_cert: dict[str, Any], hostname: str) -> bool:
    match_hostname = getattr(ssl, "match_hostname", None)
    if not callable(match_hostname):
        return _san_dns_hostname_matches(_parse_san_dns_names(peer_cert), hostname)

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            match_hostname(peer_cert, hostname)
    except Exception:
        return False
    return True


def _san_dns_hostname_matches(dns_names: tuple[str, ...], hostname: str) -> bool:
    dnsname_match = getattr(ssl, "_dnsname_match", None)
    if not callable(dnsname_match):
        return hostname in dns_names

    for dns_name in dns_names:
        try:
            if dnsname_match(dns_name, hostname):
                return True
        except Exception:
            continue
    return False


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
