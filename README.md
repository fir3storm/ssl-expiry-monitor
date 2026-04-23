# ssl-expiry-monitor

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://www.apache.org/licenses/LICENSE-2.0)
[![Python: 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![CI](https://github.com/fir3storm/ssl-expiry-monitor/actions/workflows/ci.yml/badge.svg)](https://github.com/fir3storm/ssl-expiry-monitor/actions/workflows/ci.yml)

One-shot TLS certificate expiry monitor with SMTP email alerts. Pure Python
stdlib — `ssl`, `socket`, `smtplib` — no third-party dependencies. Designed to
be run from cron.

## What it does

Given a TOML config listing hosts and SMTP credentials, it:

1. Opens a TLS connection to each host and fetches the peer certificate.
2. Parses `notAfter`, computes days-to-expiry in UTC, detects weak TLS (< 1.2).
3. For each configured threshold (e.g., `[30, 14, 7, 1]`), sends one email
   alert per host whose remaining days ≤ the threshold.
4. Exits `0` (all healthy), `1` (at least one under lowest threshold), or
   `2` (fatal error — config, connection, cert-parse, SMTP).

## Install

```bash
pip install .
```

Editable, for development:

```bash
pip install -e ".[dev]"
```

## Usage

Quick check (no config file, no email, just report):

```bash
$ ssl-expiry-monitor --hosts github.com:443 api.github.com:443
github.com:443  217 days  expires 2026-11-25T12:00:00+00:00  (TLSv1.3)
api.github.com:443  217 days  expires 2026-11-25T12:00:00+00:00  (TLSv1.3)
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
```

## Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--config PATH` | — | TOML config file (required unless `--hosts` is given). |
| `--hosts HOST:PORT ...` | — | Quick mode: check-only, no email. |
| `--alert-threshold DAYS` | — | Override the config's `thresholds_days` with a single value. |
| `--dry-run` | off | Do not send emails; print what would be sent. |
| `--format {text,json}` | `text` | Output format. |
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

## Alert dedup caveat

Dedup is **stateless**: each run that finds a host at/below a threshold sends
an email. If you run the tool from cron every hour while a host is at 6 days,
you'll get 24 emails per day. Set your cron cadence appropriately (once per
day is usually right), or wrap the tool with your own stateful dedup.

## Limitations

- Only end-entity cert `notAfter` is checked; intermediate CAs are not tracked
  separately.
- The weak-TLS flag compares the negotiated version as a string (`TLSv1.1` <
  `TLSv1.2`); it does not inspect cipher suite strength.
- On a handshake error, the host is reported as errored but no email is sent.

## License

Apache-2.0 — see [LICENSE](LICENSE).

---

Powered by **Abhirup Guha**.
