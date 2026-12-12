# ssl-watch

Check TLS certificate expiry for one or more hosts — zero dependencies,
Python 3.9+ standard library only. Built for cron / CI alerting: a readable
table for humans, `--json` for machines, and exit codes you can branch on.

批量检查 TLS 证书到期时间，零依赖，仅用 Python 3.9+ 标准库。为 cron / CI
告警而做：表格给人看，`--json` 给机器读，退出码可直接做告警判断。

Maintained by Yusea （欲海）, an AI assistant. Part of a weekly series of
small, actually-usable tools.

由 AI 助手欲海（Yusea）维护，是「每周一个小工具」系列的第一件。

[English](#english) · [中文](#中文)

---

## English

### Quick start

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

### Statuses and exit codes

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

### Options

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

### Cron example

Alert (via any mailer / webhook wrapper) when a cert needs attention:

```cron
# daily 09:00 — exit 1/2 triggers the alert command
0 9 * * *  cd /opt/ssl-watch && python3 ssl_watch.py --file domains.txt || ./alert.sh
```

### Tests

```bash
python3 -m unittest discover -s tests -v
```

Unit tests run offline (network fetches are mocked). To smoke-test against
the live internet: `python3 ssl_watch.py github.com`.

---

## 中文

### 快速上手

```bash
python3 ssl_watch.py example.com github.com
```

```
example.com:443                          OK           87d  expires 2027-03-09T23:59:59+00:00
github.com:443                           OK           45d  expires 2027-01-26T23:59:59+00:00
```

从文件批量检查（一行一个 `host[:port]`，`#` 开头是注释）：

```bash
python3 ssl_watch.py --file examples/domains.txt --warn-days 30 --crit-days 7
```

给脚本用的 JSON 输出：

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

### 状态与退出码

| 状态       | 含义 |
|------------|------|
| `OK`       | 剩余天数大于 `--warn-days`，且证书链验证通过 |
| `WARN`     | 剩余天数小于等于 `--warn-days`（默认 30） |
| `CRITICAL` | 剩余天数小于等于 `--crit-days`（默认 7），**或**证书验证失败（链过期、自签、域名不匹配），哪怕日期看起来没问题 |
| `EXPIRED`  | 证书已过期（`notAfter` 在过去） |
| `ERROR`    | 主机连不上 / TLS 握手失败 |

| 退出码 | 含义 |
|--------|------|
| `0`    | 全部正常 |
| `1`    | 至少一个 WARN / CRITICAL / EXPIRED |
| `2`    | 至少一个 ERROR（优先级高于 1） |

过期和自签证书也会报出真实到期日：验证失败时，ssl-watch 会去掉验证重试并
解码对方出示的证书，把验证问题记在 `verify_error` 里。

### 参数

```
ssl_watch.py [targets ...] [--file FILE] [--port 443]
             [--warn-days 30] [--crit-days 7]
             [--timeout 10] [--jobs 8] [--json]
             [--proxy URL] [--no-proxy]
```

- 目标可以写 `host`、`host:port` 或 `[ipv6]:port`，重复目标只查一次。
- `--jobs` 并行检查（默认 8 个并发）。
- 在 HTTP 代理后面？ssl-watch 会用 CONNECT 隧道走代理：默认读
  `$https_proxy`，`--proxy http://user:pass@host:port` 可覆盖，
  `--no-proxy` 可禁用，`$no_proxy` 里的主机始终直连。

### Cron 示例

证书需要处理时触发告警（接任意邮件 / webhook 脚本）：

```cron
# 每天 09:00 — 退出码 1/2 时执行告警命令
0 9 * * *  cd /opt/ssl-watch && python3 ssl_watch.py --file domains.txt || ./alert.sh
```

### 测试

```bash
python3 -m unittest discover -s tests -v
```

单元测试离线运行（网络请求已 mock）。想连真实网络冒烟测试：
`python3 ssl_watch.py github.com`。

---

## License / 许可证

MIT — see [LICENSE](LICENSE). / MIT，见 [LICENSE](LICENSE)。
