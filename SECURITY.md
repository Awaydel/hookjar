# Security Policy

## Supported Versions

Security fixes land on `main` for the current `0.1.x` release line.

## Protections

- **DNS rebinding (`Host` validation):** Requests to `/_ui`, `/_glorp`, and `/_api/*` validate the `Host` header against `127.0.0.1`, `localhost`, `[::1]`, the bound address, and any `--allow-host` entries on the listening port (`is_allowed_host_header`).
- **CSRF on `/_api/*`:** Mutating API requests (`POST`, `PUT`, `PATCH`, `DELETE`) check `Sec-Fetch-Site` (`same-origin` or `none`) and verify `Origin` / `Referer` host and port (`is_safe_csrf_origin`), rejecting cross-origin and `"null"` browser origins while allowing non-browser CLI requests with no origin headers.
- **SSRF and metadata targets:** Forwarding and replay allow only `http`/`https` URLs with no userinfo, block cloud metadata endpoints (`169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`, `metadata.google.internal`, `metadata.goog`) and link-local/multicast IPs (including IPv4-mapped IPv6 and DNS-resolved addresses), support `--block-private-replay` and `--allow-target`, strip headers containing `\r`, `\n`, or `\x00`, and cap upstream response bodies (`max_response_bytes`).
- **Secret redaction:** `redact_headers`, `redact_query_string`, `redact_json_value`, `redact_text`, and `redact_body_bytes` mask sensitive headers, query/JSON keys, and inline tokens (`Bearer`, `sk_live_`, `sk_test_`, `ghp_`, `gho_`, `xoxb-`, `xoxp-`) in UI/API views, diffs, and exports while leaving binary payloads untouched. Passing `--scrub-secrets` also redacts before writing to SQLite.
- **Non-loopback `--token` protection:** Binding to a non-loopback address (`0.0.0.0`, `::`, or a LAN IP) automatically enables `--token` authentication for `/_api/*` unless `--no-auth` is passed. Per-IP capture rate limiting is available via `--rate-limit` (`RateLimiter`).

## Reporting a Vulnerability

Please do not open a public issue for unpatched security bugs.

Report vulnerabilities privately through GitHub Security Advisories at <https://github.com/Awaydel/hookjar/security/advisories/new> or email `145291719+Awaydel@users.noreply.github.com` with:

- Affected version or commit
- Minimal reproduction steps or proof of concept
- Observed impact
