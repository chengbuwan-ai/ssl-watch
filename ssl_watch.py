#!/usr/bin/env python3
"""ssl-watch: check TLS certificate expiry for one or more hosts.

Zero-dependency (Python 3.9+ standard library only). Designed for cron /
CI alerting: human-readable table by default, `--json` for machines, and
meaningful exit codes.

Exit codes:
  0  every checked certificate is OK
  1  at least one certificate is WARN / CRITICAL / EXPIRED
  2  at least one host could not be checked (network / TLS error)

Usage:
  ssl_watch.py example.com github.com
  ssl_watch.py --file domains.txt --warn-days 30 --crit-days 7
  ssl_watch.py --json example.com:8443
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import socket
import ssl
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote, urlsplit

__version__ = "1.0.0"

CERT_TIME_FORMAT = "%b %d %H:%M:%S %Y %Z"

STATUS_OK = "OK"
STATUS_WARN = "WARN"
STATUS_CRITICAL = "CRITICAL"
STATUS_EXPIRED = "EXPIRED"
STATUS_ERROR = "ERROR"
ALERT_STATUSES = {STATUS_WARN, STATUS_CRITICAL, STATUS_EXPIRED}


@dataclass
class CertResult:
    host: str
    port: int
    status: str = STATUS_ERROR
    days_left: int | None = None
    not_before: str | None = None
    not_after: str | None = None
    issuer: str | None = None
    subject: str | None = None
    sans: list[str] = field(default_factory=list)
    verify_error: str | None = None
    error: str | None = None

    def to_dict(self) -> dict:
        return {
            "host": self.host,
            "port": self.port,
            "status": self.status,
            "days_left": self.days_left,
            "not_before": self.not_before,
            "not_after": self.not_after,
            "issuer": self.issuer,
            "subject": self.subject,
            "sans": self.sans,
            "verify_error": self.verify_error,
            "error": self.error,
        }


def parse_target(raw: str, default_port: int) -> tuple[str, int]:
    """Parse 'host', 'host:port', or '[ipv6]:port' into (host, port)."""
    raw = raw.strip()
    if not raw:
        raise ValueError("empty target")
    if raw.startswith("["):
        end = raw.find("]")
        if end == -1:
            raise ValueError(f"bad IPv6 target: {raw!r}")
        host = raw[1:end]
        rest = raw[end + 1 :]
        if rest.startswith(":"):
            return host, int(rest[1:])
        return host, default_port
    if raw.count(":") == 1:
        host, _, port_s = raw.partition(":")
        return host, int(port_s)
    return raw, default_port


def parse_cert_time(value: str) -> datetime:
    """Parse an OpenSSL cert timestamp like 'Dec 12 13:28:28 2026 GMT'."""
    # OpenSSL may pad single-digit days with a second space; normalize.
    cleaned = " ".join(value.split())
    dt = datetime.strptime(cleaned, CERT_TIME_FORMAT)
    return dt.replace(tzinfo=timezone.utc)


def status_for(days_left: int, warn_days: int, crit_days: int) -> str:
    if days_left < 0:
        return STATUS_EXPIRED
    if days_left <= crit_days:
        return STATUS_CRITICAL
    if days_left <= warn_days:
        return STATUS_WARN
    return STATUS_OK


def _flatten_name(name: tuple) -> str:
    parts = []
    for rdn in name:
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts)


def _decode_der(der: bytes) -> dict:
    """Decode a DER certificate using the stdlib test decoder.

    `ssl.SSLSocket.getpeercert()` returns an empty dict when verification
    is off, so for unverifiable certs (expired, self-signed, ...) we fetch
    the raw DER and decode it via `ssl._ssl._test_decode_cert`, which is
    the same decoder CPython's own test-suite uses.
    """
    with tempfile.NamedTemporaryFile(suffix=".pem", delete=False, mode="w") as fh:
        fh.write(ssl.DER_cert_to_PEM_cert(der))
        path = fh.name
    try:
        return ssl._ssl._test_decode_cert(path)  # type: ignore[attr-defined]
    finally:
        Path(path).unlink(missing_ok=True)


@dataclass
class Proxy:
    host: str
    port: int
    username: str | None = None
    password: str | None = None


def parse_proxy(url: str) -> Proxy:
    """Parse 'http://[user:pass@]host:port' (CONNECT proxies only)."""
    parts = urlsplit(url if "://" in url else f"http://{url}")
    if parts.scheme not in ("http", "https"):
        raise ValueError(f"unsupported proxy scheme: {parts.scheme!r} (only http CONNECT)")
    if not parts.hostname:
        raise ValueError(f"bad proxy URL: {url!r}")
    return Proxy(
        host=parts.hostname,
        port=parts.port or 3128,
        username=unquote(parts.username) if parts.username else None,
        password=unquote(parts.password) if parts.password else None,
    )


def proxy_from_env() -> Proxy | None:
    for key in ("https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"):
        value = os.environ.get(key)
        if value:
            return parse_proxy(value)
    return None


def host_bypasses_proxy(host: str, no_proxy: str | None = None) -> bool:
    """True when `host` matches the NO_PROXY list (suffix match, '*' = all)."""
    if no_proxy is None:
        no_proxy = os.environ.get("no_proxy") or os.environ.get("NO_PROXY") or ""
    host = host.lower().strip("[]")
    for entry in no_proxy.split(","):
        entry = entry.strip().lower().strip("[]").lstrip(".")
        if not entry:
            continue
        if entry == "*" or host == entry or host.endswith("." + entry):
            return True
    return False


def _connect(host: str, port: int, timeout: float, proxy: Proxy | None) -> socket.socket:
    """Open a TCP connection to host:port, via an HTTP CONNECT tunnel if asked."""
    if proxy is None or host_bypasses_proxy(host):
        return socket.create_connection((host, port), timeout=timeout)

    sock = socket.create_connection((proxy.host, proxy.port), timeout=timeout)
    try:
        target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        lines = [
            f"CONNECT {target} HTTP/1.1",
            f"Host: {target}",
            "Proxy-Connection: keep-alive",
        ]
        if proxy.username:
            creds = f"{proxy.username}:{proxy.password or ''}".encode()
            lines.append("Proxy-Authorization: Basic " + base64.b64encode(creds).decode())
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())

        # Read the response headers byte-by-byte so no TLS bytes are eaten.
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(1)
            if not chunk:
                raise OSError("proxy closed connection during CONNECT")
            buf += chunk
            if len(buf) > 65536:
                raise OSError("proxy CONNECT response too large")
        status_line = buf.split(b"\r\n", 1)[0].decode("iso-8859-1", "replace")
        parts = status_line.split()
        if len(parts) < 2 or parts[1] != "200":
            raise OSError(f"proxy CONNECT failed: {status_line}")
        return sock
    except Exception:
        sock.close()
        raise


def _fetch_cert(
    host: str, port: int, timeout: float, proxy: Proxy | None = None
) -> tuple[dict, str | None]:
    """Return (cert_dict, verify_error). Raises OSError/ssl.SSLError on failure."""
    verified_ctx = ssl.create_default_context()
    verify_error: str | None = None
    try:
        with _connect(host, port, timeout, proxy) as sock:
            with verified_ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
        if cert:
            return cert, None
    except ssl.SSLCertVerificationError as exc:
        verify_error = str(exc)
    except (ssl.SSLError, OSError):
        raise

    # Verification failed (or empty dict): retry without verification so we
    # can still report expiry dates for expired / self-signed certs.
    unverified_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    unverified_ctx.check_hostname = False
    unverified_ctx.verify_mode = ssl.CERT_NONE
    with _connect(host, port, timeout, proxy) as sock:
        with unverified_ctx.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
    if not der:
        raise ssl.SSLError("server presented no certificate")
    return _decode_der(der), verify_error


def check_host(
    host: str,
    port: int,
    *,
    timeout: float = 10.0,
    warn_days: int = 30,
    crit_days: int = 7,
    now: datetime | None = None,
    proxy: Proxy | None = None,
) -> CertResult:
    result = CertResult(host=host, port=port)
    now = now or datetime.now(timezone.utc)
    try:
        cert, verify_error = _fetch_cert(host, port, timeout, proxy)
    except (OSError, ssl.SSLError) as exc:
        result.error = f"{type(exc).__name__}: {exc}"
        return result

    result.verify_error = verify_error
    try:
        not_before = parse_cert_time(cert["notBefore"])
        not_after = parse_cert_time(cert["notAfter"])
    except (KeyError, ValueError) as exc:
        result.error = f"unparseable certificate dates: {exc}"
        return result

    result.not_before = not_before.isoformat()
    result.not_after = not_after.isoformat()
    result.days_left = (not_after - now).days
    result.status = status_for(result.days_left, warn_days, crit_days)
    if verify_error and result.status in (STATUS_OK, STATUS_WARN):
        # The chain/hostname does not verify: critical regardless of how
        # many days are left on the (untrusted) certificate.
        result.status = STATUS_CRITICAL
    result.issuer = _flatten_name(cert.get("issuer", ())) or None
    result.subject = _flatten_name(cert.get("subject", ())) or None
    result.sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
    return result


def load_targets(args: argparse.Namespace) -> list[tuple[str, int]]:
    raw_targets: list[str] = list(args.targets)
    if args.file:
        for line in Path(args.file).read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                raw_targets.append(line)
    targets: list[tuple[str, int]] = []
    seen: set[tuple[str, int]] = set()
    for raw in raw_targets:
        target = parse_target(raw, args.port)
        if target not in seen:
            seen.add(target)
            targets.append(target)
    return targets


def exit_code_for(results: list[CertResult]) -> int:
    if any(r.status == STATUS_ERROR for r in results):
        return 2
    if any(r.status in ALERT_STATUSES for r in results):
        return 1
    return 0


def print_table(results: list[CertResult]) -> None:
    for r in results:
        target = f"{r.host}:{r.port}"
        if r.status == STATUS_ERROR:
            print(f"{target:<40} ERROR     {r.error}")
            continue
        days = f"{r.days_left}d" if r.days_left is not None else "?"
        line = f"{target:<40} {r.status:<9} {days:>6}  expires {r.not_after}"
        if r.verify_error:
            line += f"  (verify: {r.verify_error})"
        print(line)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ssl-watch",
        description="Check TLS certificate expiry for one or more hosts.",
    )
    parser.add_argument("targets", nargs="*", help="host or host:port (repeatable)")
    parser.add_argument("-f", "--file", help="file with one host[:port] per line (# = comment)")
    parser.add_argument("-p", "--port", type=int, default=443, help="default port (443)")
    parser.add_argument("--warn-days", type=int, default=30, help="WARN at/below this many days left (30)")
    parser.add_argument("--crit-days", type=int, default=7, help="CRITICAL at/below this many days left (7)")
    parser.add_argument("--timeout", type=float, default=10.0, help="per-host timeout seconds (10)")
    parser.add_argument("--jobs", type=int, default=8, help="parallel checks (8)")
    parser.add_argument("--proxy", help="HTTP CONNECT proxy URL (default: $https_proxy)")
    parser.add_argument("--no-proxy", action="store_true", help="ignore proxy environment variables")
    parser.add_argument("--json", action="store_true", help="emit JSON instead of a table")
    parser.add_argument("--version", action="version", version=f"ssl-watch {__version__}")
    args = parser.parse_args(argv)

    try:
        targets = load_targets(args)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
        return 2
    if not targets:
        parser.error("no targets: pass hosts as arguments or use --file")

    try:
        if args.no_proxy:
            proxy = None
        elif args.proxy:
            proxy = parse_proxy(args.proxy)
        else:
            proxy = proxy_from_env()
    except ValueError as exc:
        parser.error(str(exc))
        return 2

    def run(target: tuple[str, int]) -> CertResult:
        host, port = target
        return check_host(
            host,
            port,
            timeout=args.timeout,
            warn_days=args.warn_days,
            crit_days=args.crit_days,
            proxy=proxy,
        )

    if args.jobs > 1 and len(targets) > 1:
        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            results = list(pool.map(run, targets))
    else:
        results = [run(t) for t in targets]

    if args.json:
        print(json.dumps([r.to_dict() for r in results], indent=2, ensure_ascii=False))
    else:
        print_table(results)
    return exit_code_for(results)


if __name__ == "__main__":
    sys.exit(main())
