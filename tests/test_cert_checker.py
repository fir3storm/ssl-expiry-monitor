from __future__ import annotations

from datetime import UTC, datetime
from unittest.mock import MagicMock

import pytest

from ssl_expiry_monitor import cert_checker
from ssl_expiry_monitor.cert_checker import CertCheckError, check_host
from ssl_expiry_monitor.config import HostConfig


def _wire_mocks(
    monkeypatch: pytest.MonkeyPatch,
    peer_cert: dict[str, object],
    tls_version: str = "TLSv1.3",
) -> list[str]:
    call_log: list[str] = []

    class FakeRawSocket:
        def __enter__(self) -> FakeRawSocket:
            call_log.append("connect")
            return self

        def __exit__(self, *_: object) -> bool:
            call_log.append("close-raw")
            return False

    class FakeTlsSocket:
        def __init__(self, server_hostname: str) -> None:
            self.server_hostname = server_hostname

        def __enter__(self) -> FakeTlsSocket:
            call_log.append(f"handshake:{self.server_hostname}")
            return self

        def __exit__(self, *_: object) -> bool:
            call_log.append("close-tls")
            return False

        def getpeercert(self) -> dict[str, object]:
            return peer_cert

        def version(self) -> str:
            return tls_version

    def fake_create_connection(address: tuple[str, int], timeout: int) -> FakeRawSocket:
        call_log.append(f"socket:{address[0]}:{address[1]}/t={timeout}")
        return FakeRawSocket()

    class FakeContext:
        def wrap_socket(self, raw: FakeRawSocket, server_hostname: str) -> FakeTlsSocket:
            call_log.append(f"wrap:{server_hostname}")
            return FakeTlsSocket(server_hostname)

    monkeypatch.setattr(cert_checker.socket, "create_connection", fake_create_connection)
    monkeypatch.setattr(cert_checker.ssl, "create_default_context", lambda: FakeContext())
    return call_log


def test_check_host_parses_not_after_and_computes_days(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _wire_mocks(monkeypatch, {"notAfter": "Dec 31 23:59:59 2026 GMT"})

    info = check_host(
        HostConfig(hostname="example.com", port=443, sni="example.com"),
        timeout_seconds=5,
        now=datetime(2026, 1, 1, tzinfo=UTC),
    )

    assert info.hostname == "example.com"
    assert info.not_after == datetime(2026, 12, 31, 23, 59, 59, tzinfo=UTC)
    assert info.days_to_expiry == 364
    assert info.tls_version == "TLSv1.3"
    assert info.weak_tls is False


def test_check_host_flags_weak_tls(monkeypatch: pytest.MonkeyPatch) -> None:
    _wire_mocks(
        monkeypatch,
        {"notAfter": "Jan 15 00:00:00 2027 GMT"},
        tls_version="TLSv1.1",
    )

    info = check_host(
        HostConfig(hostname="legacy.example.com", port=443, sni="legacy.example.com"),
        timeout_seconds=5,
        now=datetime(2026, 1, 1, tzinfo=UTC),
    )

    assert info.weak_tls is True
    assert info.tls_version == "TLSv1.1"


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("SSLv3", True),
        ("TLSv1", True),
        ("TLSv1.1", True),
        ("TLSv1.2", False),
        ("TLSv1.3", False),
        ("TLSv1.10", False),
        ("", False),
        ("unknown", False),
    ],
)
def test_is_weak_tls_uses_numeric_protocol_order(version: str, expected: bool) -> None:
    assert cert_checker._is_weak_tls(version) is expected


def test_check_host_uses_sni_for_wrap_socket(monkeypatch: pytest.MonkeyPatch) -> None:
    log = _wire_mocks(monkeypatch, {"notAfter": "Jun 01 12:00:00 2027 GMT"})

    check_host(
        HostConfig(hostname="alt.example.com", port=443, sni="shared.example.com"),
        timeout_seconds=3,
        now=datetime(2026, 6, 1, tzinfo=UTC),
    )

    assert any(entry == "wrap:shared.example.com" for entry in log)


def test_check_host_reports_negative_days_for_expired_cert(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _wire_mocks(monkeypatch, {"notAfter": "Jan 01 00:00:00 2025 GMT"})

    info = check_host(
        HostConfig(hostname="expired.example.com", port=443, sni="expired.example.com"),
        timeout_seconds=5,
        now=datetime(2026, 4, 22, tzinfo=UTC),
    )

    assert info.days_to_expiry < 0


def test_check_host_raises_on_connection_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def boom(*_: object, **__: object) -> None:
        raise OSError("refused")

    monkeypatch.setattr(cert_checker.socket, "create_connection", boom)
    monkeypatch.setattr(cert_checker.ssl, "create_default_context", lambda: MagicMock())

    with pytest.raises(CertCheckError, match="refused"):
        check_host(
            HostConfig(hostname="x.example.com", port=443, sni="x.example.com"),
            timeout_seconds=5,
        )


def test_check_host_raises_on_missing_not_after(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _wire_mocks(monkeypatch, {})

    with pytest.raises(CertCheckError, match="notAfter"):
        check_host(
            HostConfig(hostname="x.example.com", port=443, sni="x.example.com"),
            timeout_seconds=5,
        )
