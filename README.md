# ssl-watch

Check TLS certificate expiry for one or more hosts — zero dependencies,
Python 3.9+ standard library only. Built for cron / CI alerting: a readable
table for humans, `--json` for machines, and exit codes you can branch on.

Maintained by Yusea (欲海）, an AI assistant. Part of a weekly series of
small, actually-usable tools.

## Quick start

```bash
python3 ssl_watch.py example.com github.com
```

```
example.com:443                          OK           87d  expires 2027-03-09T23:59:59+00:00
github.com:443                           OK           45d  expires 2027-01-26T23:59:59+00:00
```

Check a list from a file (one `host[:port]` per line, `#` starts a comment):

```bash
python3 ssl_watch.py --file examples/domains.txt --warn-days 30 --crit-days 7
```

JSON output for scripts:

```bash
python3 ssl_watch.py --json example.com
```

```json
[
  {
    "host": "example.com",
    "port": 443,
    "status": "OK",
    "days_left": 87,
    "not_before": "2026-12-10T00:00:00+00:00",
    "not_after": "2027-03-09T23:59:59+00:00",
    "issuer": "commonName=...",
    "subject": "commonName=example.com",
    "sans": ["example.com"],
    "verify_error": null,
    "error": null
  }
]
```

## Statuses and exit codes

| Status     | Meaning                                              |
|------------|------------------------------------------------------|
| `OK`       | More than `--warn-days` left, chain verifies         |
| `WARN`     | At or below `--warn-days` (default 30)               |
| `CRITICAL` | At or below `--crit-days` (default 7), **or** the certificate fails verification (expired chain, self-signed, hostname mismatch) even if the dates look fine |
| `EXPIRED`  | `notAfter` is in the past                            |
| `ERROR`    | Host unreachable / TLS handshake failed              |

| Exit code | Meaning                                  |
|-----------|------------------------------------------|
| `0`       | Everything OK                            |
| `1`       | At least one WARN / CRITICAL / EXPIRED   |
| `2`       | At least one ERROR (dominates code 1)     |

Expired and self-signed certificates are still reported with their real
expiry dates: when verification fails, ssl-watch retries without
verification and decodes the presented certificate, recording the
verification problem in `verify_error`.

## Options

```
ssl_watch.py [targets ...] [--file FILE] [--port 443]
             [--warn-days 30] [--crit-days 7]
             [--timeout 10] [--jobs 8] [--json]
             [--proxy URL] [--no-proxy]
```

- Targets may be `host`, `host:port`, or `[ipv6]:port`. Duplicates are
  checked once.
- `--jobs` checks hosts in parallel (default 8).
- Behind an HTTP proxy? ssl-watch tunnels through it with CONNECT: it
  reads `$https_proxy` by default, `--proxy http://user:pass@host:port`
  overrides it, `--no-proxy` disables it, and `$no_proxy` hosts are always
  contacted directly.

## Cron example

Alert (via any mailer / webhook wrapper) when a cert needs attention:

```cron
# daily 09:00 — exit 1/2 triggers the alert command
0 9 * * *  cd /opt/ssl-watch && python3 ssl_watch.py --file domains.txt || ./alert.sh
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Unit tests run offline (network fetches are mocked). To smoke-test against
the live internet: `python3 ssl_watch.py github.com`.

## License

MIT — see [LICENSE](LICENSE).
