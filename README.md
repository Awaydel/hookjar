# <img src="assets/logo.svg" width="28" height="28" alt="hookjar logo" /> hookjar

<table>
  <tr>
    <td>
      <p>Local HTTP webhook catcher, diff tool and replay proxy in pure Python. Zero third-party runtime dependencies, so Stripe keys and customer payloads stay on your machine instead of random online bin sites.</p>
      <p>
        <a href="https://github.com/Awaydel/hookjar/actions/workflows/ci.yml"><img src="https://github.com/Awaydel/hookjar/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
        <a href="https://github.com/Awaydel/hookjar/actions/workflows/security.yml"><img src="https://github.com/Awaydel/hookjar/actions/workflows/security.yml/badge.svg" alt="Security" /></a>
        <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License" /></a>
      </p>
    </td>
    <td width="165" align="center">
      <img src="assets/cat.gif" width="145" alt="cat debugging webhooks" /><br />
      <sub>me watching webhooks arrive at 2am</sub>
    </td>
  </tr>
</table>

![hookjar live web inspector](assets/ui-preview.png)

## What it does

- **Captures any HTTP request**: `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, chunked bodies, `x-www-form-urlencoded` forms and raw binary payloads stored in SQLite (WAL mode) or `:memory:` (`--ephemeral`).
- **Live web UI (`/_ui`)**: Server-Sent Events stream, traffic sparkline, status counters, search/method filters, JSON highlighting, one-click Replay and keyboard shortcuts (`j`/`k`/`/`/`r`).
- **Provider signature checks**: verifies **GitHub** (`X-Hub-Signature-256`), **Stripe** (`Stripe-Signature` multi-`v1` + timestamp), **Slack** (`X-Slack-Signature`), **Telegram** (`X-Telegram-Bot-Api-Secret-Token`), **GitLab** (`X-Gitlab-Token`) and generic HMAC-SHA256.
- **Traffic simulator & test sender**: run `hookjar listen --demo`, `hookjar sim --chaos`, or click **Simulate** / **Send Test** in `/_ui` to stream realistic multi-provider webhooks, bad signatures and token leaks locally.
- **Request diff**: compare any two requests (`hookjar diff A B` or **Diff Mode** in `/_ui`) across headers, query params and sorted JSON bodies.
- **HAR 1.2 / NDJSON / JSON export**: `hookjar export -f har -o trace.har` for Chrome DevTools, Insomnia or bug reports.
- **Proxy & mock rules**: forward traffic to `--forward http://localhost:3000` or return custom statuses, headers, delays and echo responses (`"echo": true`) from `hookjar.example.json`.

## Security

- **Secret redaction (`Shield: ON`)**: masks `Authorization`, `Cookie`, signature headers, query tokens, JSON secret keys and inline `Bearer`/`sk_live_`/`ghp_` patterns in the UI, `show`, `curl`, `diff` and exports by default. Pass `--scrub-secrets` to mask before writing to SQLite.
- **SSRF & header-injection checks**: blocks forwarding/replay to cloud metadata hosts (`169.254.169.254`, `100.100.100.200`, `metadata.google.internal`), strips CRLF headers, caps upstream responses at 10 MiB and supports `--allow-target` and `--block-private-replay`.
- **DNS rebinding & CSRF guards**: checks `Host`, `Origin` and `Sec-Fetch-Site` on `/_ui` and `/_api/*`, serves `/_ui` with per-response CSP script nonces, `nosniff` and `X-Frame-Options: DENY`.
- **Auth token & rate limiting**: optional `--token` (auto-generated when binding to non-loopback addresses unless `--no-auth` is passed) and per-IP `--rate-limit`.

Details in [SECURITY.md](SECURITY.md).

## Install

Requires Python `3.10+`.

```bash
git clone https://github.com/Awaydel/hookjar.git
cd hookjar
pip install -e .
```

Or run in Docker (non-root `hookjar` user, SQLite in `/data`):

```bash
docker build -t hookjar .
docker run --rm -p 4040:4040 -v hookjar_data:/data hookjar
```

## Quick start

```bash
# Start catcher + live web UI with simulated traffic
hookjar listen --port 4040 --demo --open

# Or stream realistic chaos traffic from another terminal
hookjar sim --rate 2 --chaos --secret dev-github-secret

# Send one signed Stripe webhook
hookjar send stripe --secret whsec_test

# Proxy & log traffic going to your local backend
hookjar listen --port 4040 --forward http://localhost:3000

# Verify signatures and serve mock responses
hookjar listen --secret dev-github-secret --rules hookjar.example.json
```

(And if you click the logo in `/_ui` or hit `GET /_glorp`, there's a small teapot surprise.)

## CLI commands

```text
hookjar listen   Start capture server and live UI (--demo streams sample traffic)
hookjar sim      Stream simulated multi-provider webhook traffic (--chaos injects faults)
hookjar send     Fire a signed webhook preset (github|stripe|slack|telegram|gitlab|glorp|custom)
hookjar list     List captured requests (-m POST, -s stripe, --json)
hookjar show ID  Inspect headers & body (ID prefixes work; --reveal unmasks secrets)
hookjar diff A B Compare headers, query params and JSON body between two requests
hookjar replay   Re-send a captured request to --to URL
hookjar curl ID  Export as a shell-quoted curl command (--reveal to include secrets)
hookjar export   Export traffic as HAR 1.2, JSON or NDJSON (-f har -o out.har)
hookjar stats    Print summary counts, avg latency and top paths
hookjar delete   Delete a single request by ID or unique prefix
hookjar clear    Delete all stored requests
```

Common `listen` flags:

| Flag | Default | Purpose |
| --- | --- | --- |
| `--host` / `-p, --port` | `127.0.0.1` / `4040` | Bind address & port |
| `-f, --forward` | `None` | Forward incoming requests to target base URL |
| `--db` / `--ephemeral` | `~/.hookjar/requests.db` | SQLite file path or in-memory mode |
| `--max-rows` | `1000` | Rolling SQLite row cap (`0` = unlimited) |
| `--secret` / `--rules` | `None` | Global webhook secret / JSON mock rules file |
| `--token` / `--no-auth` | auto on non-loopback | Bearer/cookie auth token for `/_api/*` and UI login |
| `--allow-target` | `[]` | Restrict `--forward` / `replay` hostnames (`*.example.com`) |
| `--block-private-replay` | `false` | Disallow replaying/forwarding to loopback & private LAN IPs |
| `--scrub-secrets` | `false` | Redact secrets before writing to SQLite |
| `--no-redact` | `false` | Show unmasked secrets by default in UI/API |
| `--rate-limit` | `0` | Per-IP capture rate limit in req/s (`0` = off) |
| `--demo` | `false` | Start background traffic simulator on boot |

## Layout

```text
src/hookjar/
  cli.py         # CLI subcommands and terminal formatting
  server.py      # ThreadingHTTPServer, chunked reader, CSP/CSRF/auth, SSE, /_api/*
  storage.py     # SQLite WAL store, stats queries and retention pruning
  security.py    # SSRF guard, secret redaction, Host/CSRF checks, rate limiter
  rules.py       # mock rules, GitHub/Stripe/Slack/Telegram/GitLab signatures & presets
  simulator.py   # multi-provider webhook & chaos traffic simulator
  forwarder.py   # HTTP/HTTPS proxy & replay client
  diffing.py     # header, query and sorted JSON diff engine
  exporter.py    # HAR 1.2, JSON and NDJSON exporter
  curl_export.py # shell-quoted curl generator
  ui/index.html  # dark inspector frontend
```

## Tests

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

## License

MIT - see [LICENSE](LICENSE).
