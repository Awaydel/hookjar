from __future__ import annotations

import hashlib
import hmac
import json
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SIGNATURE_HEADERS = (
    "x-hub-signature-256",
    "x-signature-256",
    "x-hookjar-signature",
)

_TOKEN_SIGNATURE_HEADERS = (
    "x-telegram-bot-api-secret-token",
    "x-gitlab-token",
)

_PROVIDER_HEADERS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("github", ("x-github-event", "x-hub-signature-256")),
    ("stripe", ("stripe-signature",)),
    ("slack", ("x-slack-signature",)),
    ("telegram", ("x-telegram-bot-api-secret-token",)),
    ("gitlab", ("x-gitlab-event", "x-gitlab-token")),
    ("glorp", ("x-alien-cat",)),
)


@dataclass(slots=True)
class MockRule:
    path_prefix: str = "/"
    exact: bool = False
    methods: list[str] = field(default_factory=list)
    status: int = 200
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    delay_ms: int = 0
    secret: str | None = None
    echo: bool = False

    def matches(self, method: str, path: str) -> bool:
        if self.methods and method.upper() not in self.methods:
            return False
        if self.exact:
            return path == self.path_prefix
        return path.startswith(self.path_prefix)


def load_rules(path: str | Path) -> list[MockRule]:
    raw_text = Path(path).read_text(encoding="utf-8")
    payload = json.loads(raw_text)
    items = payload.get("rules", payload) if isinstance(payload, dict) else payload
    if not isinstance(items, list):
        raise ValueError("Rules file must be a JSON array or an object with a 'rules' list.")

    rules: list[MockRule] = []
    for idx, entry in enumerate(items):
        if not isinstance(entry, dict):
            raise ValueError(f"Rule #{idx} must be a JSON object.")
        methods = [str(m).upper() for m in entry.get("methods", [])]
        raw_headers = {str(k): str(v) for k, v in entry.get("headers", {}).items()}
        body_val: Any = entry.get("body", "")
        if isinstance(body_val, (dict, list)):
            body_bytes = json.dumps(body_val, ensure_ascii=False).encode("utf-8")
            raw_headers.setdefault("Content-Type", "application/json; charset=utf-8")
        else:
            body_bytes = str(body_val).encode("utf-8")

        rules.append(
            MockRule(
                path_prefix=str(entry.get("path", "/")),
                exact=bool(entry.get("exact", False)),
                methods=methods,
                status=int(entry.get("status", 200)),
                headers=raw_headers,
                body=body_bytes,
                delay_ms=max(0, int(entry.get("delay_ms", 0))),
                secret=str(entry["secret"]) if entry.get("secret") else None,
                echo=bool(entry.get("echo", False)),
            )
        )
    return rules


def detect_provider(headers: list[tuple[str, str]]) -> str:
    names = {k.lower() for k, _ in headers}
    for provider, candidates in _PROVIDER_HEADERS:
        if any(name in names for name in candidates):
            return provider
    ua = next((v.lower() for k, v in headers if k.lower() == "user-agent"), "")
    for hint, provider in (
        ("stripe/", "stripe"),
        ("github-hookshot", "github"),
        ("slackbot", "slack"),
        ("telegram", "telegram"),
        ("gitlab", "gitlab"),
    ):
        if hint in ua:
            return provider
    return "generic"


def _constant_time_eq(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def _timestamp_valid(raw_ts: str, *, max_age_seconds: int, check_timestamp: bool) -> int | None:
    try:
        ts = int(raw_ts.strip())
    except ValueError:
        return None
    if check_timestamp and max_age_seconds > 0 and abs(time.time() - ts) > max_age_seconds:
        return None
    return ts


def _verify_stripe(
    raw_body: bytes,
    provided: str,
    secret: str,
    *,
    max_age_seconds: int,
    check_timestamp: bool,
) -> str:
    t_str = ""
    v1_sigs: list[str] = []
    for part in provided.split(","):
        if "=" not in part:
            continue
        key, value = part.split("=", 1)
        key = key.strip()
        value = value.strip()
        if key == "t" and not t_str:
            t_str = value
        elif key == "v1" and value:
            v1_sigs.append(value.lower())

    if not t_str or not v1_sigs:
        return "mismatch"
    if _timestamp_valid(t_str, max_age_seconds=max_age_seconds, check_timestamp=check_timestamp) is None:
        return "mismatch"

    signed_payload = f"{t_str}.".encode("utf-8") + raw_body
    expected = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest().lower()
    # Check every v1 candidate without short-circuiting during secret rotation.
    matched = False
    for sig in v1_sigs:
        if _constant_time_eq(expected, sig):
            matched = True
    return "verified" if matched else "mismatch"


def _verify_slack(
    raw_body: bytes,
    provided: str,
    lowered: dict[str, tuple[str, str]],
    secret: str,
    *,
    max_age_seconds: int,
    check_timestamp: bool,
) -> str:
    ts_entry = lowered.get("x-slack-request-timestamp")
    if ts_entry is None or not ts_entry[1].strip():
        return "mismatch"
    ts_str = ts_entry[1].strip()
    if _timestamp_valid(ts_str, max_age_seconds=max_age_seconds, check_timestamp=check_timestamp) is None:
        return "mismatch"

    sig_str = provided.strip()
    if "=" not in sig_str:
        return "mismatch"
    version, provided_hex = sig_str.split("=", 1)
    if version.lower() != "v0":
        return "mismatch"

    basestring = f"v0:{ts_str}:".encode("utf-8") + raw_body
    expected = hmac.new(secret.encode("utf-8"), basestring, hashlib.sha256).hexdigest().lower()
    return "verified" if _constant_time_eq(expected, provided_hex.strip().lower()) else "mismatch"


def _verify_generic_hmac(raw_body: bytes, provided: str, secret: str) -> str:
    provided_hex = provided.strip()
    if "=" in provided_hex:
        prefix, digest_part = provided_hex.split("=", 1)
        if prefix.lower() != "sha256":
            return "mismatch"
        provided_hex = digest_part.strip()

    expected = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return "verified" if _constant_time_eq(expected.lower(), provided_hex.lower()) else "mismatch"


def verify_hmac_signature(
    raw_body: bytes,
    headers: list[tuple[str, str]],
    secret: str | None,
    *,
    max_age_seconds: int = 300,
    check_timestamp: bool = False,
) -> tuple[str, str]:
    """Return (status, header_name) for webhook signature/token verification."""
    if not secret:
        return "none", ""

    lowered = {k.lower(): (k, v) for k, v in headers}

    if "stripe-signature" in lowered:
        matched_name, provided = lowered["stripe-signature"]
        if not provided.strip():
            return "missing", ""
        status = _verify_stripe(
            raw_body,
            provided,
            secret,
            max_age_seconds=max_age_seconds,
            check_timestamp=check_timestamp,
        )
        return status, matched_name

    if "x-slack-signature" in lowered:
        matched_name, provided = lowered["x-slack-signature"]
        if not provided.strip():
            return "missing", ""
        status = _verify_slack(
            raw_body,
            provided,
            lowered,
            secret,
            max_age_seconds=max_age_seconds,
            check_timestamp=check_timestamp,
        )
        return status, matched_name

    for token_header in _TOKEN_SIGNATURE_HEADERS:
        if token_header in lowered:
            matched_name, provided = lowered[token_header]
            if not provided.strip():
                return "missing", ""
            status = "verified" if _constant_time_eq(provided.strip(), secret) else "mismatch"
            return status, matched_name

    matched_name = ""
    provided = ""
    for candidate in SIGNATURE_HEADERS:
        if candidate in lowered:
            matched_name, provided = lowered[candidate]
            break

    if not provided:
        return "missing", ""

    return _verify_generic_hmac(raw_body, provided, secret), matched_name


def _preset_payload(provider: str, now_ts: int) -> dict[str, Any]:
    if provider == "github":
        return {
            "ref": "refs/heads/main",
            "before": "0" * 40,
            "after": "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
            "repository": {
                "id": 102938475,
                "name": "hookjar-demo",
                "full_name": "acme/hookjar-demo",
                "private": False,
            },
            "pusher": {"name": "octocat", "email": "octocat@example.com"},
            "sender": {"login": "octocat"},
            "commits": [
                {
                    "id": "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
                    "message": "chore: trigger webhook smoke test",
                    "timestamp": "2026-01-01T12:00:00Z",
                    "author": {"name": "Octocat", "email": "octocat@example.com"},
                    "added": ["webhook.txt"],
                    "removed": [],
                    "modified": [],
                }
            ],
        }
    if provider == "stripe":
        return {
            "id": f"evt_{uuid.uuid4().hex[:24]}",
            "object": "event",
            "api_version": "2024-06-20",
            "created": now_ts,
            "type": "invoice.paid",
            "livemode": False,
            "data": {
                "object": {
                    "id": f"in_{uuid.uuid4().hex[:24]}",
                    "object": "invoice",
                    "customer": "cus_hookjar_001",
                    "subscription": "sub_hookjar_001",
                    "amount_paid": 4900,
                    "currency": "usd",
                    "status": "paid",
                    "paid": True,
                }
            },
        }
    if provider == "slack":
        event_ts = f"{now_ts}.000100"
        return {
            "token": "verification_token_placeholder",
            "team_id": "T01234567",
            "api_app_id": "A01234567",
            "type": "event_callback",
            "event_id": f"Ev{uuid.uuid4().hex[:10].upper()}",
            "event_time": now_ts,
            "event": {
                "type": "app_mention",
                "user": "U01234567",
                "text": "<@U0BOT1234> webhook check",
                "ts": event_ts,
                "channel": "C01234567",
                "event_ts": event_ts,
            },
        }
    if provider == "telegram":
        return {
            "update_id": 100000001,
            "message": {
                "message_id": 42,
                "from": {
                    "id": 987654321,
                    "is_bot": False,
                    "first_name": "Alice",
                    "username": "alice_dev",
                },
                "chat": {
                    "id": 987654321,
                    "first_name": "Alice",
                    "username": "alice_dev",
                    "type": "private",
                },
                "date": now_ts,
                "text": "/start hookjar",
            },
        }
    if provider == "gitlab":
        return {
            "object_kind": "push",
            "event_name": "push",
            "ref": "refs/heads/main",
            "project": {"id": 42, "name": "hookjar-demo", "path_with_namespace": "acme/hookjar-demo"},
            "commits": [{"id": "a1b2c3d4", "message": "chore: gitlab webhook test"}],
        }
    if provider == "glorp":
        return {
            "event": "glorp.vibe_check",
            "from": "mothership",
            "compilers": ["gemini", "claude", "tab"],
            "status": "vibing",
            "coffee_remaining": 0.12,
        }
    return {
        "event": "webhook.test",
        "source": "hookjar",
        "timestamp": now_ts,
        "data": {"ok": True, "id": f"evt_{uuid.uuid4().hex[:12]}"},
    }


_PRESET_DEFAULTS: dict[str, tuple[str, str]] = {
    "github": ("/webhooks/github", "GitHub-Hookshot/hookjar"),
    "stripe": ("/webhooks/stripe", "Stripe/1.0 (+https://stripe.com/docs/webhooks)"),
    "slack": ("/webhooks/slack", "Slackbot 1.0 (+https://api.slack.com/robots)"),
    "telegram": ("/webhooks/telegram", "TelegramBot/1.0"),
    "gitlab": ("/webhooks/gitlab", "GitLab/16.0"),
    "glorp": ("/webhooks/glorp", "Glorp-Mothership/1.0"),
    "custom": ("/webhooks/custom", "hookjar-preset/0.1"),
    "generic": ("/webhooks/generic", "hookjar-preset/0.1"),
}


def generate_signed_preset(
    provider: str,
    *,
    path: str | None = None,
    secret: str | None = None,
    custom_body: bytes | None = None,
) -> dict[str, Any]:
    norm = provider.strip().lower()
    if norm not in _PRESET_DEFAULTS:
        supported = ", ".join(sorted(_PRESET_DEFAULTS))
        raise ValueError(f"Unknown provider preset {provider!r}; expected one of: {supported}")

    default_path, user_agent = _PRESET_DEFAULTS[norm]
    if path is None:
        target_path = default_path
    else:
        target_path = path if path.startswith("/") else f"/{path}"

    now_ts = int(time.time())
    if custom_body is not None:
        body = custom_body
    else:
        body = json.dumps(_preset_payload(norm, now_ts), ensure_ascii=False).encode("utf-8")

    headers: list[tuple[str, str]] = [
        ("Content-Type", "application/json; charset=utf-8"),
        ("User-Agent", user_agent),
    ]

    if norm == "github":
        headers.append(("X-GitHub-Event", "push"))
        headers.append(("X-GitHub-Delivery", str(uuid.uuid4())))
        if secret:
            sig = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
            headers.append(("X-Hub-Signature-256", f"sha256={sig}"))
    elif norm == "stripe":
        if secret:
            ts_str = str(now_ts)
            signed = f"{ts_str}.".encode("utf-8") + body
            sig = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
            headers.append(("Stripe-Signature", f"t={ts_str},v1={sig}"))
    elif norm == "slack":
        if secret:
            ts_str = str(now_ts)
            basestring = f"v0:{ts_str}:".encode("utf-8") + body
            sig = hmac.new(secret.encode("utf-8"), basestring, hashlib.sha256).hexdigest()
            headers.append(("X-Slack-Request-Timestamp", ts_str))
            headers.append(("X-Slack-Signature", f"v0={sig}"))
    elif norm == "telegram":
        if secret:
            headers.append(("X-Telegram-Bot-Api-Secret-Token", secret))
    elif norm == "gitlab":
        headers.append(("X-Gitlab-Event", "Push Hook"))
        if secret:
            headers.append(("X-Gitlab-Token", secret))
    else:
        if norm == "glorp":
            headers.append(("X-Alien-Cat", "glorp"))
        if secret:
            sig = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
            headers.append(("X-Hookjar-Signature", f"sha256={sig}"))

    return {
        "method": "POST",
        "path": target_path,
        "headers": headers,
        "body": body,
    }
