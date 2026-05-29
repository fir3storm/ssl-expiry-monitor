from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from ssl_expiry_monitor import cli, runner
from ssl_expiry_monitor.cert_checker import CertInfo
from ssl_expiry_monitor.config import HostConfig


def _info_for(host: HostConfig, days: int) -> CertInfo:
    return CertInfo(
        hostname=host.hostname,
        port=host.port,
        sni=host.sni,
        not_after=datetime(2026, 5, 1, tzinfo=UTC),
        days_to_expiry=days,
        tls_version="TLSv1.3",
        weak_tls=False,
    )


VALID_CONFIG = """
[general]
thresholds_days = [30, 14, 7, 1]
timeout_seconds = 10

[[hosts]]
hostname = "fine.example.com"
port = 443

[[hosts]]
hostname = "urgent.example.com"
port = 443

[smtp]
host = "smtp.example.com"
port = 587
starttls = true
username_env = "SMTP_U"
password_env = "SMTP_P"
from_addr = "alerts@example.com"
to_addrs = ["sre@example.com"]
""".strip()


def test_cli_no_args_opens_menu(monkeypatch: pytest.MonkeyPatch) -> None:
    called = False

    def fake_menu() -> int:
        nonlocal called
        called = True
        return 0

    monkeypatch.setattr(cli, "run_menu", fake_menu, raising=False)

    assert cli.main([]) == 0
    assert called is True


def test_cli_menu_flag_opens_menu(monkeypatch: pytest.MonkeyPatch) -> None:
    called = False

    def fake_menu() -> int:
        nonlocal called
        called = True
        return 0

    monkeypatch.setattr(cli, "run_menu", fake_menu, raising=False)

    assert cli.main(["--menu"]) == 0
    assert called is True


def test_cli_reports_exit_zero_when_all_healthy(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    config_file = tmp_path / "config.toml"
    config_file.write_text(VALID_CONFIG, encoding="utf-8")
    monkeypatch.setattr(
        runner,
        "check_host",
        lambda host, timeout: _info_for(host, days=100),  # noqa: ARG005
    )
    monkeypatch.setattr(runner, "send_alert", lambda *a, **k: None)

    exit_code = cli.main(["--config", str(config_file)])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "fine.example.com" in captured.out


def test_cli_returns_one_when_a_host_is_under_threshold(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    config_file = tmp_path / "config.toml"
    config_file.write_text(VALID_CONFIG, encoding="utf-8")

    def fake_check(host: HostConfig, timeout: int) -> CertInfo:  # noqa: ARG001
        return _info_for(host, days=0 if host.hostname == "urgent.example.com" else 100)

    monkeypatch.setattr(runner, "check_host", fake_check)
    sent: list[object] = []
    monkeypatch.setattr(runner, "send_alert", lambda alert, smtp: sent.append(alert))

    exit_code = cli.main(["--config", str(config_file)])

    captured = capsys.readouterr()
    assert exit_code == 1
    assert len(sent) == 1
    assert "alert sent" in captured.out


def test_cli_dry_run_does_not_call_send_alert(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    config_file = tmp_path / "config.toml"
    config_file.write_text(VALID_CONFIG, encoding="utf-8")
    monkeypatch.setattr(
        runner,
        "check_host",
        lambda host, timeout: _info_for(host, days=0),  # noqa: ARG005
    )

    def explode(*_: object, **__: object) -> None:
        raise AssertionError("send_alert should not be called in dry-run")

    monkeypatch.setattr(runner, "send_alert", explode)

    exit_code = cli.main(["--config", str(config_file), "--dry-run"])

    captured = capsys.readouterr()
    assert exit_code == 1
    assert "would send" in captured.out


def test_cli_quick_mode_checks_hosts_without_smtp(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(
        cli,
        "check_host",
        lambda host, timeout: _info_for(host, days=123),  # noqa: ARG005
    )

    exit_code = cli.main(["--hosts", "example.com:443"])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "example.com:443" in captured.out
    assert "123 days" in captured.out


def test_cli_json_output_is_machine_readable(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import json as _json

    config_file = tmp_path / "config.toml"
    config_file.write_text(VALID_CONFIG, encoding="utf-8")
    monkeypatch.setattr(
        runner,
        "check_host",
        lambda host, timeout: _info_for(host, days=200),  # noqa: ARG005
    )
    monkeypatch.setattr(runner, "send_alert", lambda *a, **k: None)

    cli.main(["--config", str(config_file), "--format", "json"])

    captured = capsys.readouterr()
    payload = _json.loads(captured.out)
    assert {entry["hostname"] for entry in payload["hosts"]} == {
        "fine.example.com",
        "urgent.example.com",
    }


def test_cli_prometheus_output(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    config_file = tmp_path / "config.toml"
    config_file.write_text(VALID_CONFIG, encoding="utf-8")
    monkeypatch.setattr(
        runner,
        "check_host",
        lambda host, timeout: _info_for(host, days=200),  # noqa: ARG005
    )
    monkeypatch.setattr(runner, "send_alert", lambda *a, **k: None)

    exit_code = cli.main(["--config", str(config_file), "--format", "prometheus"])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "ssl_expiry_days" in captured.out
    assert 'hostname="fine.example.com"' in captured.out


def test_cli_validate_config_flag_reports_success(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    config_file = tmp_path / "config.toml"
    config_file.write_text(VALID_CONFIG, encoding="utf-8")

    exit_code = cli.main(["--validate-config", str(config_file)])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "config ok" in captured.out


def test_cli_hosts_file_checks_listed_hosts(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    hosts_file = tmp_path / "hosts.txt"
    hosts_file.write_text(
        "# production endpoints\nexample.com:443\n\napi.example.com:8443\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(
        cli,
        "check_host",
        lambda host, timeout: _info_for(host, days=88),  # noqa: ARG005
    )

    exit_code = cli.main(["--hosts-file", str(hosts_file)])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "example.com:443" in captured.out
    assert "api.example.com:8443" in captured.out


def test_cli_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["--version"])

    assert excinfo.value.code == 0
    captured = capsys.readouterr()
    assert "ssl-expiry-monitor" in captured.out


def test_cli_rejects_invalid_host_port_syntax(
    capsys: pytest.CaptureFixture[str],
) -> None:
    exit_code = cli.main(["--hosts", "bad-input"])

    captured = capsys.readouterr()
    assert exit_code == 2
    assert "host:port" in captured.err


def test_cli_rejects_quick_mode_ports_outside_valid_range(
    capsys: pytest.CaptureFixture[str],
) -> None:
    exit_code = cli.main(["--hosts", "example.com:70000"])

    captured = capsys.readouterr()
    assert exit_code == 2
    assert "1-65535" in captured.err


def test_menu_quick_check_delegates_to_existing_cli(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []
    inputs = iter(["1", "example.com:443 api.example.com:8443", "6"])

    monkeypatch.setattr("builtins.input", lambda _prompt="": next(inputs))
    monkeypatch.setattr(cli, "main", lambda argv=None: calls.append(argv or []) or 0)

    assert cli.run_menu() == 0
    assert calls == [["--hosts", "example.com:443", "api.example.com:8443"]]


def test_menu_dry_run_config_delegates_to_existing_cli(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    calls: list[list[str]] = []
    config_file = tmp_path / "config.toml"
    inputs = iter(["3", str(config_file), "6"])

    monkeypatch.setattr("builtins.input", lambda _prompt="": next(inputs))
    monkeypatch.setattr(cli, "main", lambda argv=None: calls.append(argv or []) or 0)

    assert cli.run_menu() == 0
    assert calls == [["--config", str(config_file), "--dry-run"]]


def test_menu_validate_config_reports_success(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    config_file = tmp_path / "config.toml"
    config_file.write_text(VALID_CONFIG, encoding="utf-8")
    inputs = iter(["4", str(config_file), "6"])

    monkeypatch.setattr("builtins.input", lambda _prompt="": next(inputs))

    assert cli.run_menu() == 0

    captured = capsys.readouterr()
    assert "config ok" in captured.out
