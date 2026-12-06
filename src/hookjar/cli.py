from __future__ import annotations

import argparse
import http.client
import json
import os
import secrets
import sys
import threading
import webbrowser
from pathlib import Path
from urllib.parse import urlsplit

from hookjar import __version__
from hookjar.curl_export import to_curl
from hookjar.diffing import diff_requests, format_diff_text
from hookjar.exporter import export_requests
from hookjar.forwarder import forward_request
from hookjar.rules import generate_signed_preset, load_rules
from hookjar.security import is_loopback_host, is_unspecified_host, validate_target_url
from hookjar.server import ServerConfig, start_server
from hookjar.simulator import TrafficSimulator, run_simulation
from hookjar.storage import CapturedRequest, RequestStore


def default_db_path() -> Path:
    custom = os.environ.get("HOOKJAR_DB")
    if custom:
        return Path(custom)
    return Path.home() / ".hookjar" / "requests.db"


def _supports_color() -> bool:
    return sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def _c(text: str, code: str, *, enabled: bool) -> str:
    if not enabled:
        return text
    return f"\033[{code}m{text}\033[0m"


def _method_color(method: str) -> str:
    return {
        "GET": "34",
        "POST": "32",
        "PUT": "33",
        "PATCH": "36",
        "DELETE": "31",
    }.get(method.upper(), "35")


def _status_color(status: int) -> str:
    if status < 300:
        return "32"
    if status < 400:
        return "36"
    if status < 500:
        return "33"
    return "31"


def _parse_header_flags(items: list[str]) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for item in items:
        if ":" not in item:
            raise ValueError(f"Header must be 'Name: Value', got {item!r}")
        k, v = item.split(":", 1)
        parsed[k.strip()] = v.strip()
    return parsed


def _format_capture_line(rec: CapturedRequest, *, color: bool) -> str:
    ts = rec.created_at[11:19]
    method = _c(f"{rec.method:<7}", _method_color(rec.method), enabled=color)
    status = _c(str(rec.response_status), _status_color(rec.response_status), enabled=color)
    target = f"{rec.path}?{rec.query_string}" if rec.query_string else rec.path

    sig = ""
    if rec.signature_status == "verified":
        sig = _c(" [sig ok]", "32", enabled=color)
    elif rec.signature_status == "mismatch":
        sig = _c(" [sig mismatch]", "31", enabled=color)
    elif rec.signature_status == "missing":
        sig = _c(" [sig missing]", "33", enabled=color)

    fwd = f" -> {rec.forwarded_to}" if rec.forwarded_to else ""
    meta = _c(f"{rec.id} {ts}", "90", enabled=color)
    return f"{meta}  {method} {target}  {status}  {rec.body_size}B  {rec.duration_ms:.1f}ms{sig}{fwd}"


def cmd_listen(args: argparse.Namespace) -> int:
    color = _supports_color()
    db = ":memory:" if args.ephemeral else args.db
    store = RequestStore(db, max_rows=args.max_rows)

    try:
        headers = _parse_header_flags(args.header)
        rules = load_rules(args.rules) if args.rules else []
        if args.forward:
            validate_target_url(
                args.forward,
                allow_private=not args.block_private_replay,
                allow_metadata=False,
                allowlist=args.allow_target or None,
            )
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        store.close()
        return 2

    ui_token = args.token
    auto_generated_token = False
    if not ui_token and not is_loopback_host(args.host) and not args.no_auth:
        ui_token = secrets.token_urlsafe(24)
        auto_generated_token = True

    config = ServerConfig(
        host=args.host,
        port=args.port,
        forward_to=args.forward,
        forward_timeout=args.timeout,
        default_status=args.status,
        default_headers=headers,
        default_body=args.body.encode("utf-8"),
        secret=args.secret,
        rules=rules,
        ui_token=ui_token,
        allow_hosts=args.allow_host,
        allow_private_replay=not args.block_private_replay,
        target_allowlist=args.allow_target,
        scrub_secrets=args.scrub_secrets,
        redact_default=not args.no_redact,
        rate_limit_rps=args.rate_limit,
    )

    print_lock = threading.Lock()

    def on_capture(rec: CapturedRequest) -> None:
        if args.quiet:
            return
        with print_lock:
            print(_format_capture_line(rec, color=color), flush=True)

    srv = start_server(config, store, on_capture=on_capture)
    actual_port = srv.server_port
    display_host = "127.0.0.1" if is_unspecified_host(config.host) else config.host
    base_url = f"http://{display_host}:{actual_port}"
    ui_url = f"{base_url}/_ui"

    if not args.quiet:
        print(f"hookjar v{__version__}")
        print(f"  catch : http://{config.host}:{actual_port}/*")
        print(f"  ui    : {ui_url}")
        if config.forward_to:
            print(f"  proxy : -> {config.forward_to}")
        print(f"  store : {db}")
        if config.rules:
            print(f"  rules : {len(config.rules)} loaded")
        if ui_token:
            suffix = " (auto-generated for non-loopback bind)" if auto_generated_token else ""
            print(f"  token : {ui_token}{suffix}")
        elif not is_loopback_host(config.host):
            print("  warn  : listening on non-loopback address with --no-auth!")
        print("press Ctrl+C to stop\n", flush=True)

    demo_sim: TrafficSimulator | None = None
    if args.demo:
        demo_sim = TrafficSimulator(
            base_url,
            rate_per_sec=1.2,
            secret=config.secret,
            chaos=True,
        )
        demo_sim.start()

    if args.open:
        webbrowser.open(ui_url)

    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        if not args.quiet:
            print("\nshutting down...")
    finally:
        if demo_sim is not None:
            demo_sim.stop()
        srv.shutdown()
        srv.server_close()
        store.close()
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    store = RequestStore(args.db)
    try:
        items = store.list(limit=args.limit, method=args.method, search=args.search)
        if args.json:
            print(
                json.dumps(
                    [r.to_summary_dict(redact=not args.reveal) for r in items],
                    indent=2,
                    ensure_ascii=False,
                )
            )
            return 0
        if not items:
            print("no captured requests")
            return 0
        color = _supports_color()
        for item in items:
            print(_format_capture_line(item, color=color))
        return 0
    finally:
        store.close()


def cmd_show(args: argparse.Namespace) -> int:
    store = RequestStore(args.db)
    try:
        rec = store.get(args.id)
        if rec is None:
            print(f"request not found: {args.id}", file=sys.stderr)
            return 1
        redact = not args.reveal
        detail = rec.to_detail_dict(redact=redact)
        if args.json:
            print(json.dumps(detail, indent=2, ensure_ascii=False))
            return 0

        target = f"{detail['path']}?{detail['query_string']}" if detail["query_string"] else detail["path"]
        print(f"{rec.method} {target}")
        print(f"ID        : {rec.id}")
        print(f"Provider  : {detail['provider']}")
        print(f"Timestamp : {rec.created_at}")
        print(f"Remote    : {rec.remote_addr}")
        print(f"Response  : {rec.response_status} ({rec.duration_ms:.1f} ms)")
        if rec.signature_status != "none":
            print(f"Signature : {rec.signature_status} ({rec.signature_header or '-'})")
        if detail["forwarded_to"]:
            print(f"Forwarded : {detail['forwarded_to']}")

        print("\nHeaders:")
        for k, v in detail["headers"]:
            print(f"  {k}: {v}")

        print("\nBody:")
        if detail["body_json"] is not None:
            print(json.dumps(detail["body_json"], indent=2, ensure_ascii=False))
        elif detail["body_is_binary"]:
            print(f"<binary {rec.body_size} bytes>")
        elif detail["body_text"]:
            print(detail["body_text"])
        else:
            print("<empty>")
        return 0
    finally:
        store.close()


def cmd_replay(args: argparse.Namespace) -> int:
    store = RequestStore(args.db)
    try:
        rec = store.get(args.id)
        if rec is None:
            print(f"request not found: {args.id}", file=sys.stderr)
            return 1
        try:
            res = forward_request(
                target_base_url=args.to,
                method=rec.method,
                path=rec.path,
                query_string=rec.query_string,
                headers=rec.headers,
                body=rec.body,
                timeout=args.timeout,
                exact_path=True,
                is_replay=True,
                allow_private=not args.block_private_replay,
            )
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

        print(f"replayed {rec.id} -> {res.target_url}")
        print(f"status: {res.status} ({res.duration_ms:.1f} ms)")
        if res.error:
            print(f"error : {res.error}", file=sys.stderr)
            return 1
        if res.body:
            try:
                text = res.body.decode("utf-8")
                try:
                    parsed = json.loads(text)
                    print(json.dumps(parsed, indent=2, ensure_ascii=False))
                except ValueError:
                    print(text)
            except UnicodeDecodeError:
                print(f"<binary {len(res.body)} bytes>")
        return 0
    finally:
        store.close()


def cmd_curl(args: argparse.Namespace) -> int:
    store = RequestStore(args.db)
    try:
        rec = store.get(args.id)
        if rec is None:
            print(f"request not found: {args.id}", file=sys.stderr)
            return 1
        print(to_curl(rec, base_url=args.base_url, redact=not args.reveal))
        return 0
    finally:
        store.close()


def cmd_diff(args: argparse.Namespace) -> int:
    store = RequestStore(args.db)
    try:
        left = store.get(args.left)
        right = store.get(args.right)
        if left is None or right is None:
            missing = args.left if left is None else args.right
            print(f"request not found: {missing}", file=sys.stderr)
            return 1
        data = diff_requests(left, right, redact=not args.reveal)
        if args.json:
            print(json.dumps(data, indent=2, ensure_ascii=False))
        else:
            print(format_diff_text(data))
        return 0
    finally:
        store.close()


def cmd_export(args: argparse.Namespace) -> int:
    store = RequestStore(args.db)
    try:
        records = store.list(limit=args.limit, method=args.method, search=args.search)
        payload, _, _ = export_requests(records, fmt=args.format, redact=not args.reveal)
        if args.output:
            Path(args.output).write_bytes(payload)
            print(f"exported {len(records)} request(s) to {args.output}")
        else:
            sys.stdout.buffer.write(payload)
            if not payload.endswith(b"\n"):
                sys.stdout.buffer.write(b"\n")
        return 0
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    finally:
        store.close()


def cmd_send(args: argparse.Namespace) -> int:
    body_bytes = args.body.encode("utf-8") if args.body is not None else None
    try:
        preset = generate_signed_preset(
            args.provider,
            path=args.path,
            secret=args.secret,
            custom_body=body_bytes,
        )
        target_url = validate_target_url(args.to, allow_private=True, allow_metadata=False)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    parsed = urlsplit(target_url)
    base_path = parsed.path.rstrip("/")
    req_path = f"{base_path}{preset['path']}" if base_path else preset["path"]

    conn: http.client.HTTPConnection | None = None
    try:
        if parsed.scheme == "https":
            conn = http.client.HTTPSConnection(parsed.netloc, timeout=10.0)
        else:
            conn = http.client.HTTPConnection(parsed.netloc, timeout=10.0)
        conn.request(preset["method"], req_path, body=preset["body"], headers=dict(preset["headers"]))
        resp = conn.getresponse()
        resp_body = resp.read()
        print(f"{preset['method']} {parsed.scheme}://{parsed.netloc}{req_path} -> {resp.status}")
        if resp_body:
            print(resp_body.decode("utf-8", errors="replace"))
        return 0
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        if conn is not None:
            conn.close()


def cmd_sim(args: argparse.Namespace) -> int:
    try:
        run_simulation(
            args.to,
            rate_per_sec=args.rate,
            max_events=args.count,
            secret=args.secret,
            chaos=args.chaos,
            seed=args.seed,
            quiet=args.quiet,
        )
        return 0
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


def cmd_stats(args: argparse.Namespace) -> int:
    store = RequestStore(args.db)
    try:
        data = store.stats()
        if args.json:
            print(json.dumps(data, indent=2, ensure_ascii=False))
            return 0
        print(f"Total      : {data['total']}")
        print(
            f"Statuses   : 2xx={data['status_2xx']}  4xx={data['status_4xx']}  5xx={data['status_5xx']}"
        )
        print(f"Avg time   : {data['avg_duration_ms']:.2f} ms")
        print(
            f"Signatures : verified={data['verified_signatures']}  mismatch={data['mismatch_signatures']}"
        )
        if data["top_paths"]:
            print("\nTop paths:")
            for entry in data["top_paths"]:
                print(f"  {entry['count']:>4}  {entry['path']}")
        return 0
    finally:
        store.close()


def cmd_delete(args: argparse.Namespace) -> int:
    store = RequestStore(args.db)
    try:
        rec = store.get(args.id)
        if rec is None or not store.delete(rec.id):
            print(f"request not found: {args.id}", file=sys.stderr)
            return 1
        print(f"deleted {rec.id}")
        return 0
    finally:
        store.close()


def cmd_clear(args: argparse.Namespace) -> int:
    store = RequestStore(args.db)
    try:
        deleted = store.clear()
        print(f"cleared {deleted} request(s)")
        return 0
    finally:
        store.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hookjar",
        description="Local HTTP webhook catcher, request inspector, and replay proxy.",
    )
    parser.add_argument("--version", action="version", version=f"hookjar {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    db_default = str(default_db_path())

    p_listen = sub.add_parser("listen", help="Start HTTP capture server and live web UI")
    p_listen.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    p_listen.add_argument("-p", "--port", type=int, default=4040, help="Listen port (default: 4040)")
    p_listen.add_argument("-f", "--forward", default=None, help="Forward captured traffic to target base URL")
    p_listen.add_argument("--timeout", type=float, default=15.0, help="Upstream forward timeout in seconds")
    p_listen.add_argument("--db", default=db_default, help="SQLite DB file path")
    p_listen.add_argument("--ephemeral", action="store_true", help="Keep requests in memory only")
    p_listen.add_argument("--max-rows", type=int, default=1000, help="Maximum stored requests (0 = unlimited)")
    p_listen.add_argument("--status", type=int, default=200, help="Default mock response status code")
    p_listen.add_argument("--body", default='{"ok": true}', help="Default mock response body")
    p_listen.add_argument("--header", action="append", default=[], help="Extra response header ('Name: Value')")
    p_listen.add_argument("--secret", default=None, help="HMAC/webhook secret for signature verification")
    p_listen.add_argument("--rules", default=None, help="Path to JSON mock rules file")
    p_listen.add_argument("--token", default=None, help="Protect /_api/* with Bearer/cookie auth token")
    p_listen.add_argument("--no-auth", action="store_true", help="Allow non-loopback bind without auto-generated token")
    p_listen.add_argument("--allow-host", action="append", default=[], help="Extra allowed Host/Origin hostname")
    p_listen.add_argument("--allow-target", action="append", default=[], help="Restrict replay/forward hosts")
    p_listen.add_argument("--block-private-replay", action="store_true", help="Block forwarding/replay to private IPs")
    p_listen.add_argument("--scrub-secrets", action="store_true", help="Redact secrets before writing to SQLite")
    p_listen.add_argument("--no-redact", action="store_true", help="Disable default secret masking in UI/API")
    p_listen.add_argument("--rate-limit", type=float, default=0.0, help="Per-IP capture rate limit (req/s, 0=off)")
    p_listen.add_argument("--demo", action="store_true", help="Stream simulated webhook traffic on startup")
    p_listen.add_argument("--open", action="store_true", help="Open web UI in browser on start")
    p_listen.add_argument("-q", "--quiet", action="store_true", help="Suppress request log lines")
    p_listen.set_defaults(func=cmd_listen)

    p_list = sub.add_parser("list", help="List captured requests")
    p_list.add_argument("--db", default=db_default, help="SQLite DB file path")
    p_list.add_argument("-n", "--limit", type=int, default=30, help="Number of requests to show")
    p_list.add_argument("-m", "--method", default=None, help="Filter by HTTP method")
    p_list.add_argument("-s", "--search", default=None, help="Filter by path, header, or body substring")
    p_list.add_argument("--json", action="store_true", help="Output JSON")
    p_list.add_argument("--reveal", action="store_true", help="Include unredacted secrets in JSON output")
    p_list.set_defaults(func=cmd_list)

    p_show = sub.add_parser("show", help="Inspect a captured request by ID or prefix")
    p_show.add_argument("id", help="Request ID or unique prefix")
    p_show.add_argument("--db", default=db_default, help="SQLite DB file path")
    p_show.add_argument("--json", action="store_true", help="Output JSON")
    p_show.add_argument("--reveal", action="store_true", help="Reveal redacted headers/tokens/keys")
    p_show.set_defaults(func=cmd_show)

    p_replay = sub.add_parser("replay", help="Replay a captured request to a target URL")
    p_replay.add_argument("id", help="Request ID or unique prefix")
    p_replay.add_argument("--to", required=True, help="Target URL")
    p_replay.add_argument("--timeout", type=float, default=15.0, help="Request timeout in seconds")
    p_replay.add_argument("--block-private-replay", action="store_true", help="Block private/loopback targets")
    p_replay.add_argument("--db", default=db_default, help="SQLite DB file path")
    p_replay.set_defaults(func=cmd_replay)

    p_curl = sub.add_parser("curl", help="Export a captured request as a cURL command")
    p_curl.add_argument("id", help="Request ID or unique prefix")
    p_curl.add_argument("--base-url", default="http://127.0.0.1:4040", help="Target base URL for curl")
    p_curl.add_argument("--reveal", action="store_true", help="Include unredacted secrets in curl output")
    p_curl.add_argument("--db", default=db_default, help="SQLite DB file path")
    p_curl.set_defaults(func=cmd_curl)

    p_diff = sub.add_parser("diff", help="Compare two captured requests side by side")
    p_diff.add_argument("left", help="First request ID or unique prefix")
    p_diff.add_argument("right", help="Second request ID or unique prefix")
    p_diff.add_argument("--json", action="store_true", help="Output diff JSON")
    p_diff.add_argument("--reveal", action="store_true", help="Disable secret redaction before diffing")
    p_diff.add_argument("--db", default=db_default, help="SQLite DB file path")
    p_diff.set_defaults(func=cmd_diff)

    p_export = sub.add_parser("export", help="Export captured requests as HAR 1.2, JSON, or NDJSON")
    p_export.add_argument("-f", "--format", choices=("har", "json", "ndjson"), default="har", help="Export format")
    p_export.add_argument("-o", "--output", default=None, help="Output file path (default: stdout)")
    p_export.add_argument("-n", "--limit", type=int, default=100, help="Number of requests to export")
    p_export.add_argument("-m", "--method", default=None, help="Filter by HTTP method")
    p_export.add_argument("-s", "--search", default=None, help="Filter by substring")
    p_export.add_argument("--reveal", action="store_true", help="Include unredacted secrets in export")
    p_export.add_argument("--db", default=db_default, help="SQLite DB file path")
    p_export.set_defaults(func=cmd_export)

    p_send = sub.add_parser("send", help="Send a signed test webhook preset")
    p_send.add_argument("provider", choices=("github", "stripe", "slack", "telegram", "gitlab", "glorp", "custom"))
    p_send.add_argument("--to", default="http://127.0.0.1:4040", help="Target hookjar base URL")
    p_send.add_argument("--path", default=None, help="Override request path")
    p_send.add_argument("--secret", default=None, help="Signing secret for webhook signature")
    p_send.add_argument("--body", default=None, help="Override request body string")
    p_send.set_defaults(func=cmd_send)

    p_sim = sub.add_parser("sim", help="Generate realistic webhook traffic into a running hookjar instance")
    p_sim.add_argument("--to", default="http://127.0.0.1:4040", help="Target hookjar base URL")
    p_sim.add_argument("--rate", type=float, default=1.5, help="Average requests per second (default: 1.5)")
    p_sim.add_argument("-n", "--count", type=int, default=0, help="Stop after N events (0 = run until Ctrl+C)")
    p_sim.add_argument("--secret", default=None, help="Signing secret for provider signatures")
    p_sim.add_argument("--chaos", action="store_true", help="Inject bad signatures, malformed JSON, and bearer tokens")
    p_sim.add_argument("--seed", type=int, default=None, help="PRNG seed for repeatable streams")
    p_sim.add_argument("-q", "--quiet", action="store_true", help="Suppress per-request output")
    p_sim.set_defaults(func=cmd_sim)

    p_stats = sub.add_parser("stats", help="Show summary counts and top captured paths")
    p_stats.add_argument("--json", action="store_true", help="Output JSON")
    p_stats.add_argument("--db", default=db_default, help="SQLite DB file path")
    p_stats.set_defaults(func=cmd_stats)

    p_del = sub.add_parser("delete", help="Delete one captured request by ID or unique prefix")
    p_del.add_argument("id", help="Request ID or unique prefix")
    p_del.add_argument("--db", default=db_default, help="SQLite DB file path")
    p_del.set_defaults(func=cmd_delete)

    p_clear = sub.add_parser("clear", help="Delete all stored requests")
    p_clear.add_argument("--db", default=db_default, help="SQLite DB file path")
    p_clear.set_defaults(func=cmd_clear)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))
