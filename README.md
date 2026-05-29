# ssl-expiry-monitor

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://www.apache.org/licenses/LICENSE-2.0)
[![Python: 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![CI](https://github.com/fir3storm/ssl-expiry-monitor/actions/workflows/ci.yml/badge.svg)](https://github.com/fir3storm/ssl-expiry-monitor/actions/workflows/ci.yml)

One-shot TLS certificate expiry monitor with SMTP and webhook alerts. Pure
Python stdlib — `ssl`, `socket`, `smtplib`, `urllib` — no third-party
dependencies. Designed to be run from cron.

## What it does

Given a TOML config listing hosts and alert credentials, it:

1. Opens a TLS connection to each host and fetches the peer certificate.
2. Parses expiry, issuer, subject, SANs, serial number, hostname match status,
   and weak TLS (< 1.2).
3. For each configured threshold (e.g., `[30, 14, 7, 1]`), sends SMTP and/or
   webhook alerts per host whose remaining days are at or below the threshold.
4. Exits `0` (all healthy), `1` (at least one under lowest threshold), or
   `2` (fatal error — config, connection, cert-parse, SMTP, or webhook).

## Install

```bash
pip install .
```

Editable, for development:

```bash
pip install -e ".[dev]"
```

## Usage

Interactive menu:

```bash
$ ssl-expiry-monitor
```

You can also open the menu explicitly:

```bash
$ ssl-expiry-monitor --menu
```

Quick check (no config file, no email, just report):

```bash
$ ssl-expiry-monitor --hosts github.com:443 api.github.com:443
github.com:443  217 days  expires 2026-11-25T12:00:00+00:00  (TLSv1.3)
api.github.com:443  217 days  expires 2026-11-25T12:00:00+00:00  (TLSv1.3)
```

Quick check from a host file:

```bash
$ ssl-expiry-monitor --hosts-file hosts.txt
```

Config-driven run with SMTP alerts:

```bash
$ ssl-expiry-monitor --config /etc/ssl-expiry-monitor.toml
```

Dry-run — shows what would be emailed without actually sending:

```bash
$ ssl-expiry-monitor --config /etc/ssl-expiry-monitor.toml --dry-run
urgent.example.com:443  3 days  expires 2026-04-25T00:00:00+00:00  (TLSv1.3)
alert would send: urgent.example.com:443 (threshold=7 days)
```

Validate a config without checking hosts:

```bash
$ ssl-expiry-monitor --validate-config /etc/ssl-expiry-monitor.toml
config ok
```

Prometheus text output:

```bash
$ ssl-expiry-monitor --config /etc/ssl-expiry-monitor.toml --format prometheus
```

Cron entry (runs daily at 08:00 UTC):

```cron
0 8 * * * SMTP_USERNAME=alerts@example.com SMTP_PASSWORD=app-password \
    /usr/local/bin/ssl-expiry-monitor --config /etc/ssl-expiry-monitor.toml
```

## Sample config (`ssl-expiry-monitor.toml`)

```toml
[general]
thresholds_days = [30, 14, 7, 1]
timeout_seconds = 10
retry_attempts = 2
retry_delay_seconds = 1.0
concurrent_checks = 4
state_file = "/var/lib/ssl-expiry-monitor/state.json"

[[hosts]]
hostname = "example.com"
port = 443
# sni defaults to hostname; override when the server multiplexes certs

[[hosts]]
hostname = "alt.example.com"
port = 8443
sni = "shared.example.com"

[smtp]
host = "smtp.gmail.com"
port = 587
starttls = true
username_env = "SMTP_USERNAME"   # credentials are read from env vars,
password_env = "SMTP_PASSWORD"   # never committed to the config file
from_addr = "alerts@example.com"
to_addrs = ["sre@example.com"]

[webhook]
url_env = "SSL_WEBHOOK_URL"      # optional generic incoming webhook URL
timeout_seconds = 10
```

At least one alert channel is required for config-driven alerting: `[smtp]`,
`[webhook]`, or both.

## Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--config PATH` | — | TOML config file. If no config, hosts, hosts file, or validation flag is given, the menu opens. |
| `--hosts HOST:PORT ...` | — | Quick mode: check-only, no email. |
| `--hosts-file PATH` | — | Quick mode from a file, one `HOST:PORT` per non-comment line. |
| `--validate-config PATH` | — | Validate a TOML config file and exit. |
| `--alert-threshold DAYS` | — | Override the config's `thresholds_days` with a single value. |
| `--dry-run` | off | Do not send emails; print what would be sent. |
| `--menu` | off | Open the interactive menu. |
| `--format {text,json,prometheus}` | `text` | Output format. |
| `--version` | — | Print version and exit. |

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | All monitored hosts are above the lowest configured threshold. |
| `1` | At least one host is at or below the lowest threshold. |
| `2` | Fatal: config parse error, connection failure, cert-parse failure, or SMTP failure. |

## Gmail SMTP note

Gmail requires an **app password** (not your regular Google password), and the
account must have 2-step verification enabled. Generate one at
<https://myaccount.google.com/apppasswords> and store it in the
`SMTP_PASSWORD` env var.

## Stateful alert dedup

Set `[general].state_file` to suppress repeated alerts for the same
host/port/SNI, threshold, and certificate expiry timestamp. When the certificate
is renewed and the expiry timestamp changes, alerts can fire again. Dry-runs do
not update the state file.

## Limitations

- Only end-entity cert `notAfter` is checked; intermediate CAs are not tracked
  separately.
- The weak-TLS flag is based on the negotiated protocol version only; it does
  not inspect cipher suite strength.
- On a handshake error, the host is reported as errored but no email is sent.

## License

Apache-2.0 — see [LICENSE](LICENSE).

---

Powered by **Abhirup Guha**.
