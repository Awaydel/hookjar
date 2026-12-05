from __future__ import annotations

import http.client
import json
import random
import threading
import time
from typing import Any
from urllib.parse import urlsplit

from hookjar.rules import generate_signed_preset
from hookjar.security import sanitize_headers, validate_target_url

_PROVIDERS: tuple[str, ...] = ("stripe", "github", "slack", "telegram", "api", "glorp")
_PROVIDER_WEIGHTS: tuple[int, ...] = (24, 24, 18, 14, 12, 8)

_STRIPE_EVENTS: tuple[str, ...] = (
    "checkout.session.completed",
    "invoice.paid",
    "customer.subscription.updated",
    "charge.failed",
)
_STRIPE_AMOUNTS: tuple[int, ...] = (1900, 4900, 9900, 14900)
_STRIPE_CURRENCIES: tuple[str, ...] = ("usd", "eur")

_GITHUB_EVENTS: tuple[str, ...] = ("push", "pull_request", "workflow_run")
_GITHUB_BRANCHES: tuple[str, ...] = (
    "main",
    "develop",
    "feat/webhook-replay",
    "fix/shield-redaction",
    "release/v1.4",
)
_GITHUB_ACTORS: tuple[str, ...] = ("octocat", "reyand", "ci-bot", "alice-dev")


def _rand_hex(rng: random.Random, length: int) -> str:
    return "".join(rng.choices("0123456789abcdef", k=length))


def _upsert_header(headers: list[tuple[str, str]], name: str, value: str) -> list[tuple[str, str]]:
    target = name.lower()
    updated: list[tuple[str, str]] = []
    replaced = False
    for k, v in headers:
        if k.lower() == target:
            if not replaced:
                updated.append((name, value))
                replaced = True
        else:
            updated.append((k, v))
    if not replaced:
        updated.append((name, value))
    return updated


def _build_stripe_event(rng: random.Random, now_ts: int, secret: str | None) -> dict[str, Any]:
    event_type = rng.choice(_STRIPE_EVENTS)
    amount = rng.choice(_STRIPE_AMOUNTS)
    currency = rng.choice(_STRIPE_CURRENCIES)
    cus_id = f"cus_{_rand_hex(rng, 14)}"

    if event_type == "checkout.session.completed":
        obj: dict[str, Any] = {
            "id": f"cs_test_{_rand_hex(rng, 20)}",
            "object": "checkout.session",
            "customer": cus_id,
            "amount_total": amount,
            "currency": currency,
            "payment_status": "paid",
            "mode": "subscription",
        }
    elif event_type == "invoice.paid":
        obj = {
            "id": f"in_{_rand_hex(rng, 24)}",
            "object": "invoice",
            "customer": cus_id,
            "subscription": f"sub_{_rand_hex(rng, 14)}",
            "amount_paid": amount,
            "currency": currency,
            "status": "paid",
            "paid": True,
        }
    elif event_type == "customer.subscription.updated":
        obj = {
            "id": f"sub_{_rand_hex(rng, 14)}",
            "object": "subscription",
            "customer": cus_id,
            "currency": currency,
            "status": rng.choice(("active", "past_due", "trialing")),
            "plan": {
                "amount": amount,
                "currency": currency,
                "interval": rng.choice(("month", "year")),
            },
        }
    else:
        obj = {
            "id": f"ch_{_rand_hex(rng, 24)}",
            "object": "charge",
            "customer": cus_id,
            "amount": amount,
            "currency": currency,
            "paid": False,
            "failure_code": rng.choice(("card_declined", "insufficient_funds", "expired_card")),
        }

    payload = {
        "id": f"evt_{_rand_hex(rng, 24)}",
        "object": "event",
        "api_version": "2024-06-20",
        "created": now_ts,
        "type": event_type,
        "livemode": False,
        "data": {"object": obj},
    }
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    return generate_signed_preset("stripe", secret=secret, custom_body=body)


def _build_github_event(rng: random.Random, now_ts: int, secret: str | None) -> dict[str, Any]:
    gh_event = rng.choice(_GITHUB_EVENTS)
    branch = rng.choice(_GITHUB_BRANCHES)
    sha = _rand_hex(rng, 40)
    actor = rng.choice(_GITHUB_ACTORS)
    repo = {
        "id": 102938475,
        "name": "hookjar-demo",
        "full_name": "acme/hookjar-demo",
        "private": False,
    }

    if gh_event == "push":
        payload: dict[str, Any] = {
            "ref": f"refs/heads/{branch}",
            "before": _rand_hex(rng, 40),
            "after": sha,
            "repository": repo,
            "pusher": {"name": actor, "email": f"{actor}@example.com"},
            "sender": {"login": actor},
            "commits": [
                {
                    "id": sha,
                    "message": rng.choice(
                        (
                            "feat: add retry jitter",
                            "fix: sanitize header values",
                            "chore: update webhook schema",
                        )
                    ),
                    "timestamp": now_ts,
                    "author": {"name": actor},
                }
            ],
        }
    elif gh_event == "pull_request":
        pr_number = rng.randint(10, 999)
        payload = {
            "action": rng.choice(("opened", "synchronize", "reopened")),
            "number": pr_number,
            "pull_request": {
                "id": rng.randint(100000, 999999),
                "number": pr_number,
                "title": rng.choice(
                    (
                        "Add webhook traffic simulator",
                        "Tighten SSRF target validation",
                        "Improve header diff formatting",
                    )
                ),
                "state": "open",
                "head": {"ref": branch, "sha": sha},
                "base": {"ref": "main"},
            },
            "repository": repo,
            "sender": {"login": actor},
        }
    else:
        payload = {
            "action": rng.choice(("requested", "completed")),
            "workflow_run": {
                "id": rng.randint(1000000, 9999999),
                "name": rng.choice(("CI", "Security", "Release")),
                "head_branch": branch,
                "head_sha": sha,
                "status": "completed",
                "conclusion": rng.choice(("success", "failure")),
            },
            "repository": repo,
            "sender": {"login": actor},
        }

    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    preset = generate_signed_preset("github", secret=secret, custom_body=body)
    preset["headers"] = _upsert_header(preset["headers"], "X-GitHub-Event", gh_event)
    return preset


def _build_slack_event(rng: random.Random, now_ts: int, secret: str | None) -> dict[str, Any]:
    event_kind = rng.choice(("app_mention", "reaction_added"))
    user = f"U{rng.randint(10000000, 99999999)}"
    channel = f"C{rng.randint(10000000, 99999999)}"
    event_ts = f"{now_ts}.{rng.randint(100000, 999999)}"

    if event_kind == "app_mention":
        inner: dict[str, Any] = {
            "type": "app_mention",
            "user": user,
            "text": rng.choice(
                (
                    "<@U0BOT1234> webhook status",
                    "<@U0BOT1234> deploy staging",
                    "<@U0BOT1234> replay last event",
                )
            ),
            "ts": event_ts,
            "channel": channel,
            "event_ts": event_ts,
        }
    else:
        inner = {
            "type": "reaction_added",
            "user": user,
            "reaction": rng.choice(("rocket", "eyes", "white_check_mark", "cat")),
            "item_user": f"U{rng.randint(10000000, 99999999)}",
            "item": {"type": "message", "channel": channel, "ts": event_ts},
            "event_ts": event_ts,
        }

    payload = {
        "team_id": "T01234567",
        "api_app_id": "A01234567",
        "type": "event_callback",
        "event_id": f"Ev{_rand_hex(rng, 10).upper()}",
        "event_time": now_ts,
        "event": inner,
    }
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    return generate_signed_preset("slack", secret=secret, custom_body=body)


def _build_telegram_event(rng: random.Random, now_ts: int, secret: str | None) -> dict[str, Any]:
    cmd = rng.choice(("/start", "/deploy", "/status"))
    text = {
        "/start": "/start hookjar",
        "/deploy": rng.choice(("/deploy staging", "/deploy prod-eu")),
        "/status": "/status workers",
    }[cmd]
    user_id = rng.randint(100000000, 999999999)
    username = rng.choice(("alice_dev", "bob_ops", "reyand", "oncall_bot"))
    payload = {
        "update_id": rng.randint(100000000, 999999999),
        "message": {
            "message_id": rng.randint(1, 9999),
            "from": {
                "id": user_id,
                "is_bot": False,
                "first_name": username.split("_", 1)[0].title(),
                "username": username,
            },
            "chat": {
                "id": user_id,
                "username": username,
                "type": "private",
            },
            "date": now_ts,
            "text": text,
        },
    }
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    return generate_signed_preset("telegram", secret=secret, custom_body=body)


def _build_glorp_event(rng: random.Random, now_ts: int, secret: str | None) -> dict[str, Any]:
    payload = {
        "event": rng.choice(("glorp.vibe_check", "glorp.mothership_ping", "glorp.purr_sync")),
        "from": "mothership",
        "sector": rng.choice(("localhost-4040", "orbit-9", "catnip-nebula")),
        "status": rng.choice(("vibing", "purring", "nominal")),
        "coffee_remaining": round(rng.uniform(0.05, 0.95), 2),
        "timestamp": now_ts,
    }
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    return generate_signed_preset("glorp", secret=secret, custom_body=body)


def _build_api_event(rng: random.Random, now_ts: int, _secret: str | None) -> dict[str, Any]:
    variant = rng.choice(("health", "flags", "session"))
    if variant == "health":
        return {
            "method": "GET",
            "path": "/health?source=probe",
            "headers": [
                ("User-Agent", "hookjar-probe/1.0"),
                ("Accept", "application/json"),
            ],
            "body": b"",
        }
    if variant == "flags":
        body = json.dumps(
            {
                "flag": "checkout-v2",
                "enabled": rng.choice((True, False)),
                "rollout_pct": rng.choice((10, 25, 50, 100)),
                "updated_at": now_ts,
            },
            ensure_ascii=False,
        ).encode("utf-8")
        return {
            "method": "PUT",
            "path": "/v1/flags/checkout-v2",
            "headers": [
                ("Content-Type", "application/json; charset=utf-8"),
                ("User-Agent", "hookjar-admin/1.0"),
            ],
            "body": body,
        }
    return {
        "method": "DELETE",
        "path": f"/v1/sessions/sess_{_rand_hex(rng, 12)}",
        "headers": [
            ("User-Agent", "hookjar-auth/1.0"),
            ("Accept", "application/json"),
        ],
        "body": b"",
    }


_BUILDERS = {
    "stripe": _build_stripe_event,
    "github": _build_github_event,
    "slack": _build_slack_event,
    "telegram": _build_telegram_event,
    "glorp": _build_glorp_event,
    "api": _build_api_event,
}


def _apply_chaos(
    rng: random.Random,
    event: dict[str, Any],
    provider: str,
    now_ts: int,
    secret: str | None,
) -> dict[str, Any]:
    candidates: tuple[str, ...]
    if event["method"] in ("POST", "PUT"):
        candidates = ("bad_sig", "malformed_json", "leak_bearer", "leak_query")
    else:
        candidates = ("bad_sig", "leak_bearer", "leak_query")

    kind = rng.choice(candidates)
    headers = list(event["headers"])

    if kind == "bad_sig":
        if provider == "stripe":
            headers = _upsert_header(headers, "Stripe-Signature", f"t={now_ts},v1={_rand_hex(rng, 64)}")
        elif provider == "github":
            headers = _upsert_header(headers, "X-Hub-Signature-256", f"sha256={_rand_hex(rng, 64)}")
        elif provider == "slack":
            headers = _upsert_header(headers, "X-Slack-Request-Timestamp", str(now_ts))
            headers = _upsert_header(headers, "X-Slack-Signature", f"v0={_rand_hex(rng, 64)}")
        elif provider == "telegram":
            bad_tok = f"bad_tg_{_rand_hex(rng, 12)}"
            if secret and bad_tok == secret:
                bad_tok = f"mismatch_{bad_tok}"
            headers = _upsert_header(headers, "X-Telegram-Bot-Api-Secret-Token", bad_tok)
        else:
            headers = _upsert_header(headers, "X-Hookjar-Signature", f"sha256={_rand_hex(rng, 64)}")
    elif kind == "malformed_json":
        event["body"] = b"{broken"
        headers = _upsert_header(headers, "Content-Type", "application/json; charset=utf-8")
    elif kind == "leak_bearer":
        headers = _upsert_header(headers, "Authorization", f"Bearer tok_test_{_rand_hex(rng, 16)}")
    else:
        sep = "&" if "?" in event["path"] else "?"
        event["path"] = f"{event['path']}{sep}api_key=sk_test_{_rand_hex(rng, 16)}"

    event["headers"] = headers
    return event


def build_sim_event(
    rng: random.Random,
    *,
    secret: str | None = None,
    chaos: bool = False,
) -> dict[str, Any]:
    """Generate a varied provider webhook or API request event using rng."""
    provider = rng.choices(_PROVIDERS, weights=_PROVIDER_WEIGHTS, k=1)[0]
    now_ts = int(time.time())
    event = _BUILDERS[provider](rng, now_ts, secret)
    if chaos and rng.random() < 0.20:
        event = _apply_chaos(rng, event, provider, now_ts, secret)
    return event


def dispatch_once(target_base_url: str, event: dict[str, Any], timeout: float = 5.0) -> int:
    """Validate target_base_url and send one HTTP event; return status code or 0 on connection error."""
    cleaned_base = validate_target_url(target_base_url, allow_private=True, allow_metadata=False)
    parsed = urlsplit(cleaned_base)

    method = str(event.get("method") or "POST").strip().upper()
    if not method or any(ch in method for ch in (" ", "\t", "\r", "\n", "\x00")):
        raise ValueError(f"Invalid HTTP method: {method!r}")

    ev_path = str(event.get("path") or "/")
    if any(ch in ev_path for ch in ("\r", "\n", "\x00")):
        raise ValueError("Event path contains invalid control characters")
    if not ev_path.startswith("/"):
        ev_path = f"/{ev_path}"

    base_path = parsed.path.rstrip("/")
    request_target = f"{base_path}{ev_path}" if base_path else ev_path

    raw_headers = event.get("headers") or []
    header_pairs = list(raw_headers.items()) if isinstance(raw_headers, dict) else list(raw_headers)
    outgoing = dict(sanitize_headers([(str(k), str(v)) for k, v in header_pairs]))

    raw_body = event.get("body", b"")
    body = raw_body if isinstance(raw_body, bytes) else str(raw_body).encode("utf-8")
    send_body: bytes | None = body if body else (b"" if method in ("POST", "PUT", "PATCH") else None)

    conn: http.client.HTTPConnection | None = None
    try:
        if parsed.scheme == "https":
            conn = http.client.HTTPSConnection(parsed.netloc, timeout=timeout)
        else:
            conn = http.client.HTTPConnection(parsed.netloc, timeout=timeout)
        conn.request(method, request_target, body=send_body, headers=outgoing)
        resp = conn.getresponse()
        resp.read()
        return int(resp.status)
    except (OSError, http.client.HTTPException):
        return 0
    finally:
        if conn is not None:
            conn.close()


def _validate_sim_params(target_url: str, rate_per_sec: float, max_events: int) -> str:
    if rate_per_sec <= 0:
        raise ValueError("rate_per_sec must be positive")
    if max_events < 0:
        raise ValueError("max_events must be non-negative")
    return validate_target_url(target_url, allow_private=True, allow_metadata=False)


class TrafficSimulator:
    """Thread-safe background traffic generator controller for the Web UI."""

    def __init__(
        self,
        target_url: str,
        rate_per_sec: float = 1.5,
        max_events: int = 0,
        secret: str | None = None,
        chaos: bool = False,
        seed: int | None = None,
    ) -> None:
        self.target_url = _validate_sim_params(target_url, rate_per_sec, max_events)
        self.rate_per_sec = float(rate_per_sec)
        self.max_events = int(max_events)
        self.secret = secret
        self.chaos = bool(chaos)
        self._rng = random.Random(seed)  # nosec B311

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._running = False
        self._sent_count = 0
        self._last_error: str | None = None

    def _is_running_unlocked(self) -> bool:
        return self._running and self._thread is not None and self._thread.is_alive()

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._is_running_unlocked()

    @property
    def sent_count(self) -> int:
        with self._lock:
            return self._sent_count

    @property
    def last_error(self) -> str | None:
        with self._lock:
            return self._last_error

    def status(self) -> dict[str, Any]:
        """Return a thread-safe snapshot of simulator state."""
        with self._lock:
            return {
                "running": self._is_running_unlocked(),
                "sent_count": self._sent_count,
                "rate_per_sec": self.rate_per_sec,
                "chaos": self.chaos,
                "max_events": self.max_events,
                "target_url": self.target_url,
                "last_error": self._last_error,
            }

    def start(self) -> None:
        """Start background traffic generation if not already running."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._sent_count = 0
            self._last_error = None
            self._running = True
            thread = threading.Thread(
                target=self._run_loop,
                name="hookjar-traffic-simulator",
                daemon=True,
            )
            self._thread = thread
            thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        """Signal the simulator thread to stop and wait up to timeout seconds."""
        with self._lock:
            self._stop_event.set()
            thread = self._thread

        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=timeout)

        with self._lock:
            if self._thread is thread and (thread is None or not thread.is_alive()):
                self._running = False
                self._thread = None

    def _run_loop(self) -> None:
        attempts = 0
        try:
            while not self._stop_event.is_set():
                event = build_sim_event(self._rng, secret=self.secret, chaos=self.chaos)
                err_msg: str | None = None
                try:
                    code = dispatch_once(self.target_url, event, timeout=2.0)
                except Exception as exc:
                    err_msg = str(exc)
                    code = 0

                with self._lock:
                    if code > 0:
                        self._sent_count += 1
                        self._last_error = None
                    else:
                        self._last_error = err_msg or f"connection failed to {self.target_url}"

                attempts += 1
                if self.max_events > 0 and attempts >= self.max_events:
                    break

                delay = self._rng.uniform(0.5 / self.rate_per_sec, 1.5 / self.rate_per_sec)
                if self._stop_event.wait(delay):
                    break
        finally:
            with self._lock:
                self._running = False


def run_simulation(
    target_url: str,
    rate_per_sec: float = 1.5,
    max_events: int = 0,
    secret: str | None = None,
    chaos: bool = False,
    seed: int | None = None,
    quiet: bool = False,
    timeout: float = 5.0,
) -> int:
    """Blocking CLI runner that sends simulated traffic and returns delivered request count."""
    cleaned_url = _validate_sim_params(target_url, rate_per_sec, max_events)
    rng = random.Random(seed)  # nosec B311

    if not quiet:
        limit = f"max {max_events}" if max_events > 0 else "continuous"
        mode = "chaos=on" if chaos else "chaos=off"
        print(f"simulating traffic -> {cleaned_url} ({rate_per_sec:.2f} req/s, {limit}, {mode})", flush=True)

    attempts = 0
    sent = 0
    try:
        while True:
            event = build_sim_event(rng, secret=secret, chaos=chaos)
            status = dispatch_once(cleaned_url, event, timeout=timeout)
            attempts += 1
            if status > 0:
                sent += 1

            if not quiet:
                tag = str(status) if status > 0 else "ERR"
                print(f"[{attempts}] {event['method']} {event['path']} -> {tag}", flush=True)

            if max_events > 0 and attempts >= max_events:
                break

            delay = rng.uniform(0.5 / rate_per_sec, 1.5 / rate_per_sec)
            time.sleep(delay)
    except KeyboardInterrupt:
        if not quiet:
            print(f"\nsimulation stopped ({sent} sent)", flush=True)

    return sent
