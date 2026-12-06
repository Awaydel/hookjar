from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import queue
import secrets
import threading
import time
from dataclasses import dataclass, field
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from typing import Any, Callable
from urllib.parse import parse_qs, unquote, urlsplit

from hookjar import __version__
from hookjar.curl_export import to_curl
from hookjar.diffing import diff_requests
from hookjar.exporter import export_requests
from hookjar.forwarder import forward_request
from hookjar.rules import MockRule, generate_signed_preset, verify_hmac_signature
from hookjar.security import (
    RateLimiter,
    is_allowed_host_header,
    is_safe_csrf_origin,
    is_unspecified_host,
    redact_body_bytes,
    redact_headers,
    redact_query_string,
    sanitize_headers,
)
from hookjar.simulator import TrafficSimulator
from hookjar.storage import CapturedRequest, RequestStore


@dataclass(slots=True)
class ServerConfig:
    host: str = "127.0.0.1"
    port: int = 4040
    forward_to: str | None = None
    forward_timeout: float = 15.0
    default_status: int = 200
    default_headers: dict[str, str] = field(default_factory=dict)
    default_body: bytes = b'{"ok": true}'
    secret: str | None = None
    rules: list[MockRule] = field(default_factory=list)
    max_body_bytes: int = 10 * 1024 * 1024
    max_response_bytes: int = 10 * 1024 * 1024
    ui_token: str | None = None
    allow_hosts: list[str] = field(default_factory=list)
    allow_private_replay: bool = True
    allow_metadata_replay: bool = False
    target_allowlist: list[str] = field(default_factory=list)
    scrub_secrets: bool = False
    redact_default: bool = True
    rate_limit_rps: float = 0.0
    rate_limit_burst: int = 120


class EventBroker:
    """Broadcasts capture/clear events to connected SSE clients."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._clients: list[queue.Queue[str | None]] = []
        self._closed = threading.Event()

    @property
    def is_closed(self) -> bool:
        return self._closed.is_set()

    def subscribe(self) -> queue.Queue[str | None]:
        q: queue.Queue[str | None] = queue.Queue(maxsize=256)
        with self._lock:
            self._clients.append(q)
        return q

    def unsubscribe(self, q: queue.Queue[str | None]) -> None:
        with self._lock:
            try:
                self._clients.remove(q)
            except ValueError:
                pass

    def publish(self, event: str, data: dict[str, Any]) -> None:
        frame = f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"
        with self._lock:
            dead: list[queue.Queue[str | None]] = []
            for q in self._clients:
                try:
                    q.put_nowait(frame)
                except queue.Full:
                    dead.append(q)
            for q in dead:
                self._clients.remove(q)

    def close(self) -> None:
        self._closed.set()
        with self._lock:
            for q in self._clients:
                try:
                    q.put_nowait(None)
                except queue.Full:
                    pass
            self._clients.clear()


class HookjarHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        store: RequestStore,
        config: ServerConfig,
        broker: EventBroker,
        on_capture: Callable[[CapturedRequest], None] | None = None,
    ) -> None:
        self.store = store
        self.config = config
        self.broker = broker
        self.on_capture = on_capture
        self.ui_html = _load_ui_html()
        self.session_secret = secrets.token_bytes(32)
        self.rate_limiter = (
            RateLimiter(config.rate_limit_rps, config.rate_limit_burst)
            if config.rate_limit_rps > 0
            else None
        )
        self.simulator: TrafficSimulator | None = None
        super().__init__(server_address, HookjarHandler)

    def make_session_cookie(self) -> str:
        nonce = secrets.token_hex(12)
        mac = hmac.new(self.session_secret, nonce.encode("ascii"), hashlib.sha256).hexdigest()
        return f"{nonce}.{mac}"

    def verify_session_cookie(self, value: str) -> bool:
        if "." not in value:
            return False
        nonce, mac = value.split(".", 1)
        expected = hmac.new(self.session_secret, nonce.encode("ascii"), hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, mac)

    def server_close(self) -> None:
        if self.simulator is not None:
            self.simulator.stop()
        self.broker.close()
        super().server_close()


def _load_ui_html() -> bytes:
    ui_file = resources.files("hookjar").joinpath("ui/index.html")
    return ui_file.read_bytes()


def _parse_int(value: str, *, default: int, minimum: int, maximum: int) -> int:
    try:
        parsed = int(value)
    except ValueError:
        return default
    return max(minimum, min(maximum, parsed))


def _parse_bool(value: str | None, *, default: bool) -> bool:
    if value is None:
        return default
    low = value.strip().lower()
    if low in ("1", "true", "yes", "on"):
        return True
    if low in ("0", "false", "no", "off"):
        return False
    return default


class HookjarHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: HookjarHTTPServer

    def log_message(self, format: str, *args: Any) -> None:
        return

    def handle_one_request(self) -> None:
        self._body_consumed = False
        try:
            self.raw_requestline = self.rfile.readline(65537)
            if len(self.raw_requestline) > 65536:
                self.requestline = ""
                self.request_version = ""
                self.command = ""
                self.send_error(HTTPStatus.REQUEST_URI_TOO_LONG)
                return
            if not self.raw_requestline:
                self.close_connection = True
                return
            if not self.parse_request():
                return
            self._dispatch()
            self.wfile.flush()
        except (TimeoutError, ConnectionResetError, BrokenPipeError):
            self.close_connection = True

    def _dispatch(self) -> None:
        parsed = urlsplit(self.path)
        raw_path = unquote(parsed.path) or "/"
        query = parsed.query

        if raw_path in ("/_ui", "/_ui/", "/_glorp", "/_glorp/") or raw_path.startswith("/_api/"):
            host_hdr = self.headers.get("Host", "")
            if not is_allowed_host_header(
                host_hdr,
                self.server.config.host,
                self.server.server_port,
                self.server.config.allow_hosts,
            ):
                self._send_json(403, {"error": "disallowed Host header"}, extra_headers=self._api_security_headers())
                return

        if raw_path in ("/_glorp", "/_glorp/"):
            if self.command not in ("GET", "HEAD"):
                self._send_json(405, {"error": "method not allowed"}, extra_headers=self._api_security_headers())
                return
            self._send_json(
                418,
                {
                    "status": "glorping",
                    "species": "felis-extraterrestria",
                    "message": "webhooks safe on localhost, keep vibing",
                    "ascii": "  /\\_/\\  ( o.o )  > ^ <",
                },
                extra_headers=[("X-Alien-Cat", "glorp"), *self._api_security_headers()],
            )
            return

        if raw_path in ("/_ui", "/_ui/"):
            if self.command != "GET":
                self._send_json(405, {"error": "method not allowed"}, extra_headers=self._api_security_headers())
                return
            nonce = secrets.token_urlsafe(16)
            html = self.server.ui_html.replace(b"__CSP_NONCE__", nonce.encode("ascii"))
            csp = (
                f"default-src 'self'; "
                f"script-src 'nonce-{nonce}'; "
                f"style-src 'self' 'unsafe-inline'; "
                f"img-src 'self' data:; "
                f"connect-src 'self'; "
                f"object-src 'none'; "
                f"base-uri 'none'; "
                f"frame-ancestors 'none'"
            )
            headers = [
                ("Content-Type", "text/html; charset=utf-8"),
                ("Content-Security-Policy", csp),
                ("X-Content-Type-Options", "nosniff"),
                ("X-Frame-Options", "DENY"),
                ("Referrer-Policy", "no-referrer"),
                ("Cache-Control", "no-store"),
            ]
            self._send_raw_response(200, headers, html)
            return

        if raw_path.startswith("/_api/"):
            self._handle_api(raw_path, query)
            return

        self._handle_capture(raw_path, query)

    def _api_security_headers(self, *, cache_control: str = "no-store") -> list[tuple[str, str]]:
        return [
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "DENY"),
            ("Referrer-Policy", "no-referrer"),
            ("Cache-Control", cache_control),
        ]

    def _is_authenticated(self) -> bool:
        expected = self.server.config.ui_token
        if not expected:
            return True

        auth_hdr = self.headers.get("Authorization", "")
        if auth_hdr.lower().startswith("bearer "):
            provided = auth_hdr[7:].strip()
            if hmac.compare_digest(provided, expected):
                return True

        tok_hdr = self.headers.get("X-Hookjar-Token", "").strip()
        if tok_hdr and hmac.compare_digest(tok_hdr, expected):
            return True

        cookie_hdr = self.headers.get("Cookie", "")
        if cookie_hdr:
            jar = SimpleCookie()
            try:
                jar.load(cookie_hdr)
                morsel = jar.get("hookjar_session")
                if morsel and self.server.verify_session_cookie(morsel.value):
                    return True
            except Exception:
                pass
        return False

    def _handle_api(self, path: str, query: str) -> None:
        sec_hdrs = self._api_security_headers()
        raw_headers = [(k, v) for k, v in self.headers.items()]

        if self.command in ("POST", "DELETE", "PUT", "PATCH"):
            if not is_safe_csrf_origin(
                raw_headers,
                self.server.config.host,
                self.server.server_port,
                self.server.config.allow_hosts,
            ):
                self._send_json(403, {"error": "cross-origin request blocked"}, extra_headers=sec_hdrs)
                return

        if path == "/_api/auth/login" and self.command == "POST":
            self._api_login(sec_hdrs)
            return

        if not self._is_authenticated():
            self._send_json(401, {"error": "authentication required"}, extra_headers=sec_hdrs)
            return

        if path == "/_api/health" and self.command == "GET":
            self._send_json(
                200,
                {
                    "ok": True,
                    "version": __version__,
                    "count": self.server.store.count(),
                    "forward_to": self.server.config.forward_to,
                    "listen": f"http://{self.server.config.host}:{self.server.server_port}",
                    "rules_count": len(self.server.config.rules),
                    "redact_default": self.server.config.redact_default,
                    "auth_required": bool(self.server.config.ui_token),
                    "sim_running": bool(self.server.simulator and self.server.simulator.is_running),
                    "stats": self.server.store.stats(),
                },
                extra_headers=sec_hdrs,
            )
            return

        if path == "/_api/events" and self.command == "GET":
            self._stream_sse()
            return

        if path == "/_api/rules" and self.command == "GET":
            rules_out = []
            for r in self.server.config.rules:
                try:
                    body_text = r.body.decode("utf-8")
                except UnicodeDecodeError:
                    body_text = f"<binary {len(r.body)} bytes>"
                body_json = None
                try:
                    body_json = json.loads(body_text)
                except ValueError:
                    pass
                rules_out.append(
                    {
                        "path": r.path_prefix,
                        "exact": r.exact,
                        "methods": r.methods,
                        "status": r.status,
                        "headers": r.headers,
                        "delay_ms": r.delay_ms,
                        "echo": r.echo,
                        "has_secret": bool(r.secret),
                        "body_text": body_text,
                        "body_json": body_json,
                    }
                )
            self._send_json(200, {"rules": rules_out}, extra_headers=sec_hdrs)
            return

        if path == "/_api/send" and self.command == "POST":
            self._api_send(sec_hdrs)
            return

        if path == "/_api/sim/status" and self.command == "GET":
            self._api_sim_status(sec_hdrs)
            return

        if path == "/_api/sim/start" and self.command == "POST":
            self._api_sim_start(sec_hdrs)
            return

        if path == "/_api/sim/stop" and self.command == "POST":
            self._api_sim_stop(sec_hdrs)
            return

        if path == "/_api/diff" and self.command == "GET":
            params = parse_qs(query, keep_blank_values=False)
            id_a = (params.get("a", [""])[0] or "").strip()
            id_b = (params.get("b", [""])[0] or "").strip()
            redact = _parse_bool(params.get("redact", [None])[0], default=self.server.config.redact_default)
            if not id_a or not id_b:
                self._send_json(400, {"error": "both 'a' and 'b' request IDs are required"}, extra_headers=sec_hdrs)
                return
            rec_a = self.server.store.get(id_a)
            rec_b = self.server.store.get(id_b)
            if rec_a is None or rec_b is None:
                self._send_json(404, {"error": "one or both requests were not found"}, extra_headers=sec_hdrs)
                return
            self._send_json(200, diff_requests(rec_a, rec_b, redact=redact), extra_headers=sec_hdrs)
            return

        if path == "/_api/export" and self.command == "GET":
            params = parse_qs(query, keep_blank_values=False)
            fmt = (params.get("format", ["json"])[0] or "json").strip().lower()
            redact = _parse_bool(params.get("redact", [None])[0], default=self.server.config.redact_default)
            limit = _parse_int(params.get("limit", ["200"])[0], default=200, minimum=1, maximum=1000)
            method = params.get("method", [None])[0]
            search = params.get("search", [None])[0]
            records = self.server.store.list(limit=limit, method=method, search=search)
            try:
                payload, ctype, filename = export_requests(records, fmt=fmt, redact=redact)
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)}, extra_headers=sec_hdrs)
                return
            headers = [
                ("Content-Type", ctype),
                ("Content-Disposition", f'attachment; filename="{filename}"'),
                *sec_hdrs,
            ]
            self._send_raw_response(200, headers, payload)
            return

        if path == "/_api/requests" and self.command == "GET":
            params = parse_qs(query, keep_blank_values=False)
            limit = _parse_int(params.get("limit", ["100"])[0], default=100, minimum=1, maximum=500)
            offset = _parse_int(params.get("offset", ["0"])[0], default=0, minimum=0, maximum=100000)
            method = params.get("method", [None])[0]
            search = params.get("search", [None])[0]
            redact = _parse_bool(params.get("redact", [None])[0], default=self.server.config.redact_default)
            items = self.server.store.list(limit=limit, offset=offset, method=method, search=search)
            self._send_json(
                200,
                {
                    "requests": [item.to_summary_dict(redact=redact) for item in items],
                    "total": self.server.store.count(),
                },
                extra_headers=sec_hdrs,
            )
            return

        if path == "/_api/requests" and self.command == "DELETE":
            deleted = self.server.store.clear()
            self.server.broker.publish("cleared", {"deleted": deleted})
            self._send_json(200, {"deleted": deleted}, extra_headers=sec_hdrs)
            return

        if path.startswith("/_api/requests/"):
            tail = path[len("/_api/requests/") :]
            if tail.endswith("/replay") and self.command == "POST":
                req_id = tail[: -len("/replay")].strip("/")
                self._api_replay(req_id, sec_hdrs)
                return

            req_id = tail.strip("/")
            if "/" not in req_id and self.command == "GET":
                params = parse_qs(query, keep_blank_values=False)
                redact = _parse_bool(params.get("redact", [None])[0], default=self.server.config.redact_default)
                record = self.server.store.get(req_id)
                if record is None:
                    self._send_json(404, {"error": "request not found"}, extra_headers=sec_hdrs)
                    return
                detail = record.to_detail_dict(redact=redact)
                base_url = f"http://{self.server.config.host}:{self.server.server_port}"
                detail["curl"] = to_curl(record, base_url=base_url, redact=redact)
                self._send_json(200, detail, extra_headers=sec_hdrs)
                return

            if "/" not in req_id and self.command == "DELETE":
                record = self.server.store.get(req_id)
                if record is None or not self.server.store.delete(record.id):
                    self._send_json(404, {"error": "request not found"}, extra_headers=sec_hdrs)
                    return
                self.server.broker.publish("deleted", {"id": record.id})
                self._send_json(200, {"deleted": True, "id": record.id}, extra_headers=sec_hdrs)
                return

        self._send_json(404, {"error": "unknown api endpoint"}, extra_headers=sec_hdrs)

    def _api_login(self, sec_hdrs: list[tuple[str, str]]) -> None:
        expected = self.server.config.ui_token
        if not expected:
            self._send_json(200, {"ok": True}, extra_headers=sec_hdrs)
            return

        body, too_large = self._read_request_body()
        if too_large:
            self._send_json(413, {"error": "body too large"}, extra_headers=sec_hdrs)
            return
        try:
            payload = json.loads(body.decode("utf-8")) if body else {}
        except ValueError:
            self._send_json(400, {"error": "invalid json body"}, extra_headers=sec_hdrs)
            return

        provided = str(payload.get("token") or "").strip()
        if not provided or not hmac.compare_digest(provided, expected):
            self._send_json(401, {"error": "invalid token"}, extra_headers=sec_hdrs)
            return

        cookie_val = self.server.make_session_cookie()
        headers = [
            ("Content-Type", "application/json; charset=utf-8"),
            ("Set-Cookie", f"hookjar_session={cookie_val}; HttpOnly; SameSite=Strict; Path=/"),
            *sec_hdrs,
        ]
        self._send_raw_response(200, headers, b'{"ok": true}')

    def _api_sim_status(self, sec_hdrs: list[tuple[str, str]]) -> None:
        if self.server.simulator is None:
            self._send_json(
                200,
                {"running": False, "sent_count": 0, "rate_per_sec": 1.5, "chaos": False},
                extra_headers=sec_hdrs,
            )
            return
        self._send_json(200, self.server.simulator.status(), extra_headers=sec_hdrs)

    def _api_sim_start(self, sec_hdrs: list[tuple[str, str]]) -> None:
        body, too_large = self._read_request_body()
        if too_large:
            self._send_json(413, {"error": "body too large"}, extra_headers=sec_hdrs)
            return
        try:
            payload = json.loads(body.decode("utf-8")) if body else {}
        except ValueError:
            self._send_json(400, {"error": "invalid json body"}, extra_headers=sec_hdrs)
            return

        try:
            rate = float(payload.get("rate", 1.5))
            max_events = int(payload.get("max_events", 0))
        except (TypeError, ValueError):
            self._send_json(400, {"error": "invalid simulation parameters"}, extra_headers=sec_hdrs)
            return

        rate = max(0.2, min(10.0, rate))
        max_events = max(0, min(500, max_events))
        chaos = bool(payload.get("chaos", True))
        secret = payload.get("secret")
        use_secret = str(secret) if secret else self.server.config.secret

        if self.server.simulator is not None:
            self.server.simulator.stop()

        connect_host = "127.0.0.1" if is_unspecified_host(self.server.config.host) else self.server.config.host
        target_url = f"http://{connect_host}:{self.server.server_port}"
        sim = TrafficSimulator(
            target_url,
            rate_per_sec=rate,
            max_events=max_events,
            secret=use_secret,
            chaos=chaos,
        )
        self.server.simulator = sim
        sim.start()
        self._send_json(200, {"ok": True, **sim.status()}, extra_headers=sec_hdrs)

    def _api_sim_stop(self, sec_hdrs: list[tuple[str, str]]) -> None:
        if self.server.simulator is not None:
            self.server.simulator.stop()
            data = {"ok": True, **self.server.simulator.status()}
        else:
            data = {"ok": True, "running": False, "sent_count": 0}
        self._send_json(200, data, extra_headers=sec_hdrs)

    def _api_send(self, sec_hdrs: list[tuple[str, str]]) -> None:
        body, too_large = self._read_request_body()
        if too_large:
            self._send_json(413, {"error": "body too large"}, extra_headers=sec_hdrs)
            return
        try:
            payload = json.loads(body.decode("utf-8")) if body else {}
        except ValueError:
            self._send_json(400, {"error": "invalid json body"}, extra_headers=sec_hdrs)
            return

        provider = str(payload.get("provider") or "custom").strip().lower()
        path = payload.get("path")
        secret = payload.get("secret")
        custom_body = payload.get("body")
        custom_bytes: bytes | None = None
        if custom_body is not None:
            if isinstance(custom_body, (dict, list)):
                custom_bytes = json.dumps(custom_body, ensure_ascii=False).encode("utf-8")
            else:
                custom_bytes = str(custom_body).encode("utf-8")

        try:
            preset = generate_signed_preset(
                provider,
                path=str(path) if path else None,
                secret=str(secret) if secret else None,
                custom_body=custom_bytes,
            )
        except ValueError as exc:
            self._send_json(400, {"error": str(exc)}, extra_headers=sec_hdrs)
            return

        connect_host = "127.0.0.1" if is_unspecified_host(self.server.config.host) else self.server.config.host
        conn: http.client.HTTPConnection | None = None
        try:
            conn = http.client.HTTPConnection(connect_host, self.server.server_port, timeout=10.0)
            hdrs = dict(preset["headers"])
            conn.request(preset["method"], preset["path"], body=preset["body"], headers=hdrs)
            resp = conn.getresponse()
            resp.read()
            latest = self.server.store.list(limit=1)
            new_id = latest[0].id if latest else None
            self._send_json(
                200,
                {
                    "ok": True,
                    "provider": provider,
                    "path": preset["path"],
                    "status": resp.status,
                    "id": new_id,
                },
                extra_headers=sec_hdrs,
            )
        except Exception as exc:
            self._send_json(500, {"error": str(exc)}, extra_headers=sec_hdrs)
        finally:
            if conn is not None:
                conn.close()

    def _api_replay(self, req_id: str, sec_hdrs: list[tuple[str, str]]) -> None:
        record = self.server.store.get(req_id)
        if record is None:
            self._send_json(404, {"error": "request not found"}, extra_headers=sec_hdrs)
            return

        body, too_large = self._read_request_body()
        if too_large:
            self._send_json(413, {"error": "body too large"}, extra_headers=sec_hdrs)
            return

        try:
            payload = json.loads(body.decode("utf-8")) if body else {}
        except ValueError:
            self._send_json(400, {"error": "invalid json body"}, extra_headers=sec_hdrs)
            return

        target = str(payload.get("to") or self.server.config.forward_to or "").strip()
        if not target:
            self._send_json(400, {"error": "missing 'to' target URL"}, extra_headers=sec_hdrs)
            return

        try:
            result = forward_request(
                target_base_url=target,
                method=record.method,
                path=record.path,
                query_string=record.query_string,
                headers=record.headers,
                body=record.body,
                timeout=self.server.config.forward_timeout,
                exact_path=True,
                is_replay=True,
                allow_private=self.server.config.allow_private_replay,
                allow_metadata=self.server.config.allow_metadata_replay,
                target_allowlist=self.server.config.target_allowlist or None,
                max_response_bytes=self.server.config.max_response_bytes,
            )
        except ValueError as exc:
            msg = str(exc)
            code = 403 if "Blocked" in msg or "allowlist" in msg else 400
            self._send_json(code, {"error": msg}, extra_headers=sec_hdrs)
            return

        resp_text: str | None = None
        resp_json: Any = None
        try:
            resp_text = result.body.decode("utf-8")
            try:
                resp_json = json.loads(resp_text)
            except ValueError:
                pass
        except UnicodeDecodeError:
            resp_text = f"<binary {len(result.body)} bytes>"

        self._send_json(
            200,
            {
                "target_url": result.target_url,
                "status": result.status,
                "duration_ms": round(result.duration_ms, 2),
                "headers": [[k, v] for k, v in result.headers],
                "body_text": resp_text,
                "body_json": resp_json,
                "error": result.error,
            },
            extra_headers=sec_hdrs,
        )

    def _stream_sse(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()

        q = self.server.broker.subscribe()
        try:
            self.wfile.write(b": connected\n\n")
            self.wfile.flush()
            while not self.server.broker.is_closed:
                try:
                    frame = q.get(timeout=15.0)
                except queue.Empty:
                    self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
                    continue

                if frame is None:
                    break
                self.wfile.write(frame.encode("utf-8"))
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            self.server.broker.unsubscribe(q)
            self.close_connection = True

    def _handle_capture(self, path: str, query: str) -> None:
        remote_addr = self.client_address[0] if self.client_address else ""
        if self.server.rate_limiter is not None and not self.server.rate_limiter.allow(remote_addr):
            self._send_json(
                429,
                {"error": "rate limit exceeded"},
                extra_headers=[("Retry-After", "1")],
            )
            return

        started = time.perf_counter()
        raw_body, too_large = self._read_request_body()
        if too_large:
            self._send_json(413, {"error": "payload exceeds max body size"})
            return

        headers = sanitize_headers([(k, v) for k, v in self.headers.items()])
        content_type = self.headers.get("Content-Type", "")

        matched_rule = self._match_rule(self.command, path)
        secret = (matched_rule.secret if matched_rule and matched_rule.secret else self.server.config.secret)
        sig_status, sig_header = verify_hmac_signature(raw_body, headers, secret)

        if matched_rule and matched_rule.delay_ms > 0:
            time.sleep(matched_rule.delay_ms / 1000.0)

        forwarded_to: str | None = None
        forward_error: str | None = None

        if self.server.config.forward_to and matched_rule is None:
            try:
                fwd = forward_request(
                    target_base_url=self.server.config.forward_to,
                    method=self.command,
                    path=path,
                    query_string=query,
                    headers=headers,
                    body=raw_body,
                    timeout=self.server.config.forward_timeout,
                    exact_path=False,
                    is_replay=False,
                    allow_private=self.server.config.allow_private_replay,
                    allow_metadata=self.server.config.allow_metadata_replay,
                    target_allowlist=self.server.config.target_allowlist or None,
                    max_response_bytes=self.server.config.max_response_bytes,
                )
                resp_status = fwd.status
                resp_headers = fwd.headers
                resp_body = fwd.body
                forwarded_to = fwd.target_url
                forward_error = fwd.error
            except ValueError as exc:
                resp_status = 403
                resp_headers = [("Content-Type", "application/json; charset=utf-8")]
                resp_body = json.dumps({"error": str(exc)}, ensure_ascii=False).encode("utf-8")
                forward_error = str(exc)
        elif matched_rule is not None:
            resp_status = matched_rule.status
            resp_headers = sanitize_headers(list(matched_rule.headers.items()))
            if matched_rule.echo:
                if not any(k.lower() == "content-type" for k, _ in resp_headers):
                    resp_headers.append(("Content-Type", "application/json; charset=utf-8"))
                req_text: str | None = None
                req_json: Any = None
                try:
                    req_text = raw_body.decode("utf-8") if raw_body else ""
                    if req_text.lstrip().startswith(("{", "[")):
                        req_json = json.loads(req_text)
                except (UnicodeDecodeError, ValueError):
                    pass
                echo_payload = {
                    "ok": True,
                    "echo": True,
                    "method": self.command,
                    "path": path,
                    "query": query,
                    "headers": [[k, v] for k, v in headers],
                    "body": req_text,
                    "json": req_json,
                }
                resp_body = json.dumps(echo_payload, ensure_ascii=False).encode("utf-8")
            else:
                resp_body = matched_rule.body
        else:
            resp_status = self.server.config.default_status
            resp_headers = sanitize_headers(list(self.server.config.default_headers.items()))
            if not any(k.lower() == "content-type" for k, _ in resp_headers):
                resp_headers.append(("Content-Type", "application/json; charset=utf-8"))
            resp_body = self.server.config.default_body

        duration_ms = (time.perf_counter() - started) * 1000.0

        stored_headers = headers
        stored_query = query
        stored_body = raw_body
        stored_resp_headers = resp_headers
        stored_resp_body = resp_body
        if self.server.config.scrub_secrets:
            stored_headers = redact_headers(headers)
            stored_query = redact_query_string(query)
            stored_body = redact_body_bytes(raw_body, content_type)
            stored_resp_headers = redact_headers(resp_headers)
            resp_ct = next((v for k, v in stored_resp_headers if k.lower() == "content-type"), "")
            stored_resp_body = redact_body_bytes(resp_body, resp_ct)

        record = self.server.store.add(
            method=self.command,
            path=path,
            query_string=stored_query,
            remote_addr=remote_addr,
            headers=stored_headers,
            body=stored_body,
            content_type=content_type,
            signature_status=sig_status,
            signature_header=sig_header,
            response_status=resp_status,
            response_headers=stored_resp_headers,
            response_body=stored_resp_body,
            duration_ms=duration_ms,
            forwarded_to=forwarded_to,
            error=forward_error,
        )

        self.server.broker.publish("request", record.to_summary_dict(redact=self.server.config.redact_default))
        if self.server.on_capture is not None:
            self.server.on_capture(record)

        self._send_raw_response(resp_status, resp_headers, resp_body)

    def _match_rule(self, method: str, path: str) -> MockRule | None:
        for rule in self.server.config.rules:
            if rule.matches(method, path):
                return rule
        return None

    def _read_request_body(self) -> tuple[bytes, bool]:
        self._body_consumed = True
        max_bytes = self.server.config.max_body_bytes
        transfer_encoding = self.headers.get("Transfer-Encoding", "").lower()
        if "chunked" in transfer_encoding:
            chunks: list[bytes] = []
            total = 0
            while True:
                line = self.rfile.readline(65536)
                if not line:
                    break
                size_str = line.split(b";", 1)[0].strip()
                chunk_size = int(size_str, 16)
                if chunk_size == 0:
                    while True:
                        trailer = self.rfile.readline(65536)
                        if not trailer or trailer in (b"\r\n", b"\n"):
                            break
                    break
                total += chunk_size
                if total > max_bytes:
                    return b"", True
                data = self.rfile.read(chunk_size)
                chunks.append(data)
                self.rfile.read(2)
            return b"".join(chunks), False

        content_length = self.headers.get("Content-Length")
        if not content_length:
            return b"", False

        length = int(content_length)
        if length <= 0:
            return b"", False
        if length > max_bytes:
            return b"", True
        return self.rfile.read(length), False

    def _send_json(
        self,
        status: int,
        data: Any,
        *,
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        headers = [("Content-Type", "application/json; charset=utf-8")]
        if extra_headers:
            headers.extend(extra_headers)
        self._send_raw_response(status, headers, body)

    def _drain_small_unread_body(self) -> bool:
        """Drain small incoming bodies before early error replies to avoid TCP RST on Windows."""
        if getattr(self, "_body_consumed", False):
            return False
        if self.headers.get("Transfer-Encoding"):
            return True
        cl = self.headers.get("Content-Length")
        if not cl:
            return False
        try:
            length = int(cl)
        except ValueError:
            return True
        if length <= 0:
            self._body_consumed = True
            return False
        if length <= 65536:
            self.rfile.read(length)
            self._body_consumed = True
            return False
        return True

    def _send_raw_response(
        self,
        status: int,
        headers: list[tuple[str, str]],
        body: bytes,
    ) -> None:
        has_unread_body = self._drain_small_unread_body()
        if has_unread_body:
            self.close_connection = True

        self.send_response(status)
        has_cl = False
        for k, v in sanitize_headers(headers):
            if k.lower() in ("transfer-encoding", "connection"):
                continue
            if k.lower() == "content-length":
                has_cl = True
            self.send_header(k, v)
        if has_unread_body:
            self.send_header("Connection", "close")
        if not has_cl:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD" and body:
            self.wfile.write(body)


def start_server(
    config: ServerConfig,
    store: RequestStore,
    on_capture: Callable[[CapturedRequest], None] | None = None,
) -> HookjarHTTPServer:
    broker = EventBroker()
    return HookjarHTTPServer((config.host, config.port), store, config, broker, on_capture=on_capture)
