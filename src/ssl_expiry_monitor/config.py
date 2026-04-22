# SPDX-License-Identifier: Apache-2.0
"""Config loader for ssl-expiry-monitor."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path


class ConfigError(Exception):
    """Raised when the configuration file is missing fields or has invalid values."""


@dataclass(frozen=True)
class GeneralConfig:
    thresholds_days: list[int]
    timeout_seconds: int


@dataclass(frozen=True)
class HostConfig:
    hostname: str
    port: int
    sni: str


@dataclass(frozen=True)
class SmtpConfig:
    host: str
    port: int
    starttls: bool
    username_env: str
    password_env: str
    from_addr: str
    to_addrs: list[str]


@dataclass(frozen=True)
class Config:
    general: GeneralConfig
    hosts: list[HostConfig]
    smtp: SmtpConfig


def load_config(path: Path | str) -> Config:
    try:
        raw = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as error:
        raise ConfigError(f"cannot read config file: {error}") from error
    except tomllib.TOMLDecodeError as error:
        raise ConfigError(f"invalid TOML: {error}") from error

    general = _parse_general(raw.get("general", {}))
    hosts = _parse_hosts(raw.get("hosts", []))
    smtp = _parse_smtp(raw.get("smtp"))
    return Config(general=general, hosts=hosts, smtp=smtp)


def _parse_general(raw: dict[str, object]) -> GeneralConfig:
    thresholds = raw.get("thresholds_days", [30, 14, 7, 1])
    if not isinstance(thresholds, list) or not thresholds:
        raise ConfigError("thresholds_days must be a non-empty list of positive integers")
    if any(not isinstance(value, int) or value <= 0 for value in thresholds):
        raise ConfigError("thresholds_days must be a non-empty list of positive integers")

    timeout_raw = raw.get("timeout_seconds", 10)
    if not isinstance(timeout_raw, int) or timeout_raw <= 0:
        raise ConfigError("timeout_seconds must be a positive integer")

    return GeneralConfig(
        thresholds_days=sorted(list(thresholds), reverse=True),
        timeout_seconds=timeout_raw,
    )


def _parse_hosts(raw: object) -> list[HostConfig]:
    if not isinstance(raw, list) or not raw:
        raise ConfigError("at least one [[hosts]] entry is required")

    hosts: list[HostConfig] = []
    for entry in raw:
        if not isinstance(entry, dict):
            raise ConfigError("host entries must be TOML tables")
        hostname = entry.get("hostname")
        port = entry.get("port")
        if not isinstance(hostname, str) or not hostname:
            raise ConfigError("host entry requires non-empty hostname")
        if not isinstance(port, int) or not (1 <= port <= 65535):
            raise ConfigError(f"host {hostname!r}: port must be an integer in 1-65535")
        sni_raw = entry.get("sni", hostname)
        if not isinstance(sni_raw, str) or not sni_raw:
            raise ConfigError(f"host {hostname!r}: sni must be a non-empty string")
        hosts.append(HostConfig(hostname=hostname, port=port, sni=sni_raw))
    return hosts


def _parse_smtp(raw: object) -> SmtpConfig:
    if raw is None:
        raise ConfigError("[smtp] section is required")
    if not isinstance(raw, dict):
        raise ConfigError("[smtp] must be a TOML table")

    required_strings = ("host", "username_env", "password_env", "from_addr")
    for key in required_strings:
        if not isinstance(raw.get(key), str) or not raw[key]:
            raise ConfigError(f"[smtp].{key} must be a non-empty string")

    port = raw.get("port")
    if not isinstance(port, int) or not (1 <= port <= 65535):
        raise ConfigError("[smtp].port must be an integer in 1-65535")

    starttls = raw.get("starttls", True)
    if not isinstance(starttls, bool):
        raise ConfigError("[smtp].starttls must be a boolean")

    to_addrs = raw.get("to_addrs")
    if not isinstance(to_addrs, list) or not to_addrs:
        raise ConfigError("[smtp].to_addrs must be a non-empty list of addresses")
    if any(not isinstance(addr, str) or not addr for addr in to_addrs):
        raise ConfigError("[smtp].to_addrs must be a non-empty list of addresses")

    return SmtpConfig(
        host=str(raw["host"]),
        port=port,
        starttls=starttls,
        username_env=str(raw["username_env"]),
        password_env=str(raw["password_env"]),
        from_addr=str(raw["from_addr"]),
        to_addrs=list(to_addrs),
    )
