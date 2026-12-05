from __future__ import annotations

import ipaddress
import json
import re
import socket
import threading
import time
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit

REDACTED = "[REDACTED]"

SENSITIVE_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "stripe-signature",
        "x-hub-signature",
        "x-hub-signature-256",
        "x-slack-signature",
        "x-signature-256",
        "x-hookjar-signature",
        "x-telegram-bot-api-secret-token",
        "x-gitlab-token",
    }
)

SENSITIVE_KEYS: frozenset[str] = frozenset(
    {
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "api_key",
        "apikey",
        "secret",
        "client_secret",
        "webhook_secret",
        "password",
        "passwd",
        "private_key",
        "auth",
        "signature",
        "sig",
    }
)

METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "169.254.169.254",
        "100.100.100.200",
        "fd00:ec2::254",
    }
)

METADATA_IPS: frozenset[str] = frozenset(
    {
        "169.254.169.254",
        "100.100.100.200",
        "fd00:ec2::254",
    }
)

_BEARER_RE = re.compile(r"\b(Bearer)\s+[A-Za-z0-9._~+/=-]+", re.IGNORECASE)
_PREFIX_TOKEN_RE = re.compile(
    r"\b(?:sk_(?:live|test)_[A-Za-z0-9_]+|gh[po]_[A-Za-z0-9_]+|xox[bp]-[A-Za-z0-9-]+)\b"
)
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")

_BINARY_MEDIA_PREFIXES = ("image/", "audio/", "video/", "font/")
_BINARY_MEDIA_TYPES = frozenset(
    {
        "application/octet-stream",
        "application/pdf",
        "application/zip",
        "application/gzip",
    }
)


def redact_text(text: str) -> str:
    if not text:
        return text
    masked = _BEARER_RE.sub(lambda m: f"{m.group(1)} {REDACTED}", text)
    return _PREFIX_TOKEN_RE.sub(REDACTED, masked)


def redact_headers(headers: list[tuple[str, str]]) -> list[tuple[str, str]]:
    result: list[tuple[str, str]] = []
    for name, value in headers:
        if name.strip().lower() in SENSITIVE_HEADERS:
            result.append((name, REDACTED))
        else:
            result.append((name, redact_text(value)))
    return result


def redact_query_string(query: str) -> str:
    if not query:
        return ""
    pairs = parse_qsl(query, keep_blank_values=True)
    redacted: list[tuple[str, str]] = []
    for key, value in pairs:
        if key.strip().lower() in SENSITIVE_KEYS:
            redacted.append((key, REDACTED))
        else:
            redacted.append((key, redact_text(value)))
    return urlencode(redacted)


def redact_json_value(value: Any) -> Any:
    if isinstance(value, dict):
        out: dict[Any, Any] = {}
        for key, item in value.items():
            if str(key).strip().lower() in SENSITIVE_KEYS:
                out[key] = None if item is None else REDACTED
            else:
                out[key] = redact_json_value(item)
        return out
    if isinstance(value, list):
        return [redact_json_value(item) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


def redact_body_bytes(raw: bytes, content_type: str = "") -> bytes:
    if not raw:
        return raw

    media_type = content_type.split(";", 1)[0].strip().lower()
    if media_type.startswith(_BINARY_MEDIA_PREFIXES) or media_type in _BINARY_MEDIA_TYPES:
        return raw

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw

    if "\x00" in text:
        return raw

    looks_json = "json" in media_type or text.lstrip().startswith(("{", "["))
    if looks_json:
        try:
            parsed = json.loads(text)
            return json.dumps(redact_json_value(parsed), ensure_ascii=False).encode("utf-8")
        except ValueError:
            return redact_text(text).encode("utf-8")

    return redact_text(text).encode("utf-8")


def sanitize_headers(headers: list[tuple[str, str]]) -> list[tuple[str, str]]:
    clean: list[tuple[str, str]] = []
    for raw_name, raw_value in headers:
        if "\r" in raw_name or "\n" in raw_name or "\x00" in raw_name:
            continue
        if "\r" in raw_value or "\n" in raw_value or "\x00" in raw_value:
            continue
        name = raw_name.strip()
        if not name or not _HEADER_NAME_RE.match(name):
            continue
        clean.append((name, raw_value))
    return clean


def _try_canonical_ip(raw: str) -> str:
    try:
        return str(ipaddress.ip_address(raw.split("%", 1)[0]))
    except ValueError:
        return raw


def _normalize_host_only(raw_host: str) -> str:
    norm = raw_host.strip().lower()
    if norm.startswith("[") and norm.endswith("]"):
        norm = norm[1:-1]
    norm = norm.rstrip(".")
    if not norm:
        return ""
    return _try_canonical_ip(norm)


def is_unspecified_host(host: str) -> bool:
    return _is_unspecified_host(_normalize_host_only(host))


def _is_unspecified_host(norm_host: str) -> bool:
    if not norm_host:
        return True
    try:
        return ipaddress.ip_address(norm_host.split("%", 1)[0]).is_unspecified
    except ValueError:
        return False


def _parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    no_zone = host.split("%", 1)[0]
    try:
        return ipaddress.ip_address(no_zone)
    except ValueError:
        # Catch integer/octal/hex/short IPv4 representations (e.g. 2852039166 or 127.1).
        try:
            return ipaddress.IPv4Address(socket.inet_aton(no_zone))
        except OSError:
            return None


def _matches_host_allowlist(host_norm: str, allowlist: list[str]) -> bool:
    host_canonical = _try_canonical_ip(host_norm)

    for raw_pat in allowlist:
        pat = raw_pat.strip().rstrip(".").lower()
        if pat.startswith("[") and pat.endswith("]"):
            pat = pat[1:-1]
        if not pat:
            continue
        if pat.startswith("*.") and len(pat) > 2:
            suffix = pat[1:]
            if host_norm.endswith(suffix) and len(host_norm) > len(suffix):
                return True
            continue
        pat = _try_canonical_ip(pat)
        if host_norm == pat or host_canonical == pat:
            return True
    return False


def _validate_ip_address(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private: bool,
    allow_metadata: bool,
) -> None:
    # Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:169.254.169.254) so IPv4 checks apply.
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    if not allow_metadata:
        if ip.is_link_local or ip.is_multicast or str(ip) in METADATA_IPS:
            raise ValueError(f"Blocked metadata/link-local target IP: {ip}")

    if not allow_private:
        if ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_unspecified:
            raise ValueError(f"Blocked private/loopback target IP: {ip}")


def validate_target_url(
    url: str,
    *,
    allow_private: bool = True,
    allow_metadata: bool = False,
    allowlist: list[str] | None = None,
) -> str:
    """Validate forwarding target URL against SSRF, scheme, and allowlist rules."""
    cleaned = url.strip()
    if not cleaned or any(ch in cleaned for ch in ("\r", "\n", "\x00")):
        raise ValueError(f"Invalid target URL: {url!r}")

    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Invalid target URL: {url!r}")

    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Target URL must not contain userinfo")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid port in target URL: {url!r}") from exc
    if port is None:
        port = 443 if scheme == "https" else 80

    hostname = parsed.hostname
    if not hostname:
        raise ValueError(f"Invalid target URL hostname: {url!r}")

    host_norm = hostname.rstrip(".").lower()
    if not host_norm:
        raise ValueError(f"Invalid target URL hostname: {url!r}")

    if not allow_metadata and host_norm in METADATA_HOSTS:
        raise ValueError(f"Blocked cloud metadata target host: {hostname!r}")

    if allowlist:
        if not _matches_host_allowlist(host_norm, allowlist):
            raise ValueError(f"Target host {hostname!r} is not in allowlist")

    ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    literal_ip = _parse_ip_literal(host_norm)
    if literal_ip is not None:
        ips.append(literal_ip)
    else:
        if not allow_private and is_loopback_host(host_norm):
            raise ValueError(f"Blocked loopback target host: {hostname!r}")
        try:
            infos = socket.getaddrinfo(host_norm, port, type=socket.SOCK_STREAM)
        except socket.gaierror:
            infos = []
        for info in infos:
            sockaddr = info[4]
            if not sockaddr:
                continue
            addr_str = str(sockaddr[0]).split("%", 1)[0]
            parsed_ip = _parse_ip_literal(addr_str)
            if parsed_ip is not None:
                ips.append(parsed_ip)

    for ip in ips:
        _validate_ip_address(ip, allow_private=allow_private, allow_metadata=allow_metadata)

    return cleaned


def is_loopback_host(host: str) -> bool:
    norm = _normalize_host_only(host)
    if not norm:
        return False
    if norm == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(norm.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_loopback


def _allowed_hosts_set(bound_host: str, extra_hosts: list[str] | None = None) -> set[str]:
    allowed: set[str] = set()
    bound_norm = _normalize_host_only(bound_host)
    if bound_norm:
        allowed.add(bound_norm)
    if is_loopback_host(bound_norm) or _is_unspecified_host(bound_norm):
        allowed.update({"127.0.0.1", "localhost", "::1"})
    if extra_hosts:
        for item in extra_hosts:
            norm = _normalize_host_only(item)
            if norm:
                allowed.add(norm)
    return allowed


def _split_host_and_port(host_header: str) -> tuple[str, int | None] | None:
    raw = host_header.strip()
    if not raw or any(ch in raw for ch in (" ", "\t", "\r", "\n", "\x00", "@", "/", "?", "#")):
        return None

    if raw.startswith("["):
        close_idx = raw.find("]")
        if close_idx <= 1:
            return None
        host_inner = raw[1:close_idx]
        rest = raw[close_idx + 1 :]
        try:
            host_norm = str(ipaddress.ip_address(host_inner.split("%", 1)[0]))
        except ValueError:
            return None
        if not rest:
            return host_norm, None
        if not rest.startswith(":"):
            return None
        port_str = rest[1:]
    elif ":" in raw:
        if raw.count(":") == 1:
            host_part, port_str = raw.split(":", 1)
            host_norm = _normalize_host_only(host_part)
        else:
            try:
                host_norm = str(ipaddress.ip_address(raw.split("%", 1)[0]))
            except ValueError:
                return None
            return host_norm, None
    else:
        host_norm = _normalize_host_only(raw)
        return (host_norm, None) if host_norm else None

    if not host_norm or not port_str.isdigit():
        return None
    port_num = int(port_str)
    if not (1 <= port_num <= 65535):
        return None
    return host_norm, port_num


def is_allowed_host_header(
    host_header: str,
    bound_host: str,
    port: int,
    extra_hosts: list[str] | None = None,
) -> bool:
    parsed = _split_host_and_port(host_header)
    if parsed is None:
        return False
    host_norm, header_port = parsed
    if port > 0 and header_port is not None and header_port != port:
        return False
    return host_norm in _allowed_hosts_set(bound_host, extra_hosts)


def is_safe_csrf_origin(
    headers: list[tuple[str, str]],
    bound_host: str,
    port: int,
    extra_hosts: list[str] | None = None,
) -> bool:
    sec_fetch_sites: list[str] = []
    origins: list[str] = []
    referers: list[str] = []

    for key, value in headers:
        lk = key.strip().lower()
        if lk == "sec-fetch-site":
            sec_fetch_sites.append(value.strip().lower())
        elif lk == "origin":
            origins.append(value.strip())
        elif lk == "referer":
            referers.append(value.strip())

    for sfs in sec_fetch_sites:
        if sfs not in ("same-origin", "none"):
            return False

    allowed = _allowed_hosts_set(bound_host, extra_hosts)

    def _matches_allowed_origin(raw_url: str) -> bool:
        if not raw_url or raw_url.lower() == "null":
            return False
        parsed = urlsplit(raw_url)
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https") or not parsed.hostname:
            return False
        if parsed.username is not None or parsed.password is not None:
            return False
        try:
            url_port = parsed.port
        except ValueError:
            return False
        effective_port = url_port if url_port is not None else (443 if scheme == "https" else 80)
        if port > 0 and effective_port != port:
            return False
        return _normalize_host_only(parsed.hostname) in allowed

    if origins:
        return all(_matches_allowed_origin(o) for o in origins)
    if referers:
        return all(_matches_allowed_origin(r) for r in referers)
    return True


class RateLimiter:
    """Thread-safe per-key token bucket rate limiter."""

    def __init__(self, rate_per_sec: float, burst: int, *, max_keys: int = 10000) -> None:
        if rate_per_sec <= 0:
            raise ValueError("rate_per_sec must be positive")
        if burst < 1:
            raise ValueError("burst must be at least 1")
        if max_keys < 1:
            raise ValueError("max_keys must be at least 1")
        self.rate_per_sec = float(rate_per_sec)
        self.burst = int(burst)
        self.max_keys = int(max_keys)
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[float, float]] = {}

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            entry = self._buckets.pop(key, None)
            if entry is None:
                tokens = float(self.burst)
                self._evict_if_needed(now)
            else:
                prev_tokens, last_ts = entry
                elapsed = max(0.0, now - last_ts)
                tokens = min(float(self.burst), prev_tokens + elapsed * self.rate_per_sec)

            if tokens >= 1.0:
                self._buckets[key] = (tokens - 1.0, now)
                return True

            self._buckets[key] = (tokens, now)
            return False

    def _evict_if_needed(self, now: float) -> None:
        if len(self._buckets) < self.max_keys:
            return
        full_refill_sec = self.burst / self.rate_per_sec
        stale = [
            k
            for k, (_, last_ts) in self._buckets.items()
            if (now - last_ts) >= full_refill_sec
        ]
        for k in stale:
            del self._buckets[k]
        while len(self._buckets) >= self.max_keys:
            oldest_key = next(iter(self._buckets))
            del self._buckets[oldest_key]
