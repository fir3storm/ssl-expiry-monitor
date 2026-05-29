from pathlib import Path

import pytest

from ssl_expiry_monitor.config import ConfigError, load_config


def write_config(tmp_path: Path, body: str) -> Path:
    config_path = tmp_path / "config.toml"
    config_path.write_text(body, encoding="utf-8")
    return config_path


def test_load_config_applies_sni_default_and_preserves_thresholds(tmp_path: Path) -> None:
    config_path = write_config(
        tmp_path,
        """
[general]
thresholds_days = [30, 14, 7, 1]
timeout_seconds = 10

[[hosts]]
hostname = "example.com"
port = 443

[[hosts]]
hostname = "alt.example.com"
port = 8443
sni = "shared.example.com"

[smtp]
host = "smtp.gmail.com"
port = 587
starttls = true
username_env = "SMTP_USERNAME"
password_env = "SMTP_PASSWORD"
from_addr = "alerts@example.com"
to_addrs = ["sre@example.com"]
""".strip(),
    )

    config = load_config(config_path)

    assert config.general.thresholds_days == [30, 14, 7, 1]
    assert config.general.timeout_seconds == 10
    assert config.hosts[0].sni == "example.com"
    assert config.hosts[1].sni == "shared.example.com"
    assert config.smtp.to_addrs == ["sre@example.com"]


def test_load_config_rejects_missing_smtp_section(tmp_path: Path) -> None:
    config_path = write_config(
        tmp_path,
        """
[general]
thresholds_days = [30, 14, 7, 1]
timeout_seconds = 10

[[hosts]]
hostname = "example.com"
port = 443
""".strip(),
    )

    with pytest.raises(ConfigError, match="smtp"):
        load_config(config_path)


def test_load_config_rejects_non_positive_thresholds(tmp_path: Path) -> None:
    config_path = write_config(
        tmp_path,
        """
[general]
thresholds_days = [30, 0, 7]
timeout_seconds = 10

[[hosts]]
hostname = "example.com"
port = 443

[smtp]
host = "smtp.gmail.com"
port = 587
starttls = true
username_env = "SMTP_USERNAME"
password_env = "SMTP_PASSWORD"
from_addr = "alerts@example.com"
to_addrs = ["sre@example.com"]
""".strip(),
    )

    with pytest.raises(ConfigError, match="thresholds_days"):
        load_config(config_path)


def test_load_config_rejects_empty_hosts_list(tmp_path: Path) -> None:
    config_path = write_config(
        tmp_path,
        """
[general]
thresholds_days = [30]
timeout_seconds = 10

[smtp]
host = "smtp.gmail.com"
port = 587
starttls = true
username_env = "SMTP_USERNAME"
password_env = "SMTP_PASSWORD"
from_addr = "alerts@example.com"
to_addrs = ["sre@example.com"]
""".strip(),
    )

    with pytest.raises(ConfigError, match="hosts"):
        load_config(config_path)


def test_load_config_accepts_webhook_only_and_general_reliability_options(
    tmp_path: Path,
) -> None:
    config_path = write_config(
        tmp_path,
        """
[general]
thresholds_days = [30, 14, 7, 1]
timeout_seconds = 10
retry_attempts = 3
retry_delay_seconds = 1.5
concurrent_checks = 4
state_file = "state.json"

[[hosts]]
hostname = "example.com"
port = 443

[webhook]
url_env = "SSL_WEBHOOK_URL"
timeout_seconds = 5
""".strip(),
    )

    config = load_config(config_path)

    assert config.general.retry_attempts == 3
    assert config.general.retry_delay_seconds == 1.5
    assert config.general.concurrent_checks == 4
    assert config.general.state_file == "state.json"
    assert config.smtp is None
    assert config.webhook is not None
    assert config.webhook.url_env == "SSL_WEBHOOK_URL"
    assert config.webhook.timeout_seconds == 5


def test_load_config_rejects_invalid_reliability_options(tmp_path: Path) -> None:
    config_path = write_config(
        tmp_path,
        """
[general]
retry_attempts = 0
timeout_seconds = 10

[[hosts]]
hostname = "example.com"
port = 443

[smtp]
host = "smtp.gmail.com"
port = 587
starttls = true
username_env = "SMTP_USERNAME"
password_env = "SMTP_PASSWORD"
from_addr = "alerts@example.com"
to_addrs = ["sre@example.com"]
""".strip(),
    )

    with pytest.raises(ConfigError, match="retry_attempts"):
        load_config(config_path)


def test_load_config_rejects_non_table_general_section(tmp_path: Path) -> None:
    config_path = write_config(
        tmp_path,
        """
general = "bad"

[[hosts]]
hostname = "example.com"
port = 443

[smtp]
host = "smtp.gmail.com"
port = 587
starttls = true
username_env = "SMTP_USERNAME"
password_env = "SMTP_PASSWORD"
from_addr = "alerts@example.com"
to_addrs = ["sre@example.com"]
""".strip(),
    )

    with pytest.raises(ConfigError, match="general"):
        load_config(config_path)
