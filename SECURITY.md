# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately to **security@paymos.io** rather than opening a public GitHub issue.

Include a minimal reproduction, affected version, and expected vs. observed behavior. Paymos Labs acknowledges reports promptly and coordinates fixes before public disclosure.

## Security Architecture & Invariants

`django-cotton-paymos` enforces fail-closed security controls across both the zero-dependency Python core and the Django Cotton UI / webhook layer:

1. **Django Cotton Components & XSS Defense (`context.py`, `templatetags/paymos_cotton.py`, `templates/cotton/paymos/*.html`):**
   - Zero `|safe` filters and zero `mark_safe` calls on untrusted data: every component value relies on Django's HTML auto-escaping after passing through `redactor` scrubbing.
   - `<c-paymos.checkout-button>` and `<c-paymos.payment-card>` validate Hosted Checkout URLs strictly against `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}` bound to `invoice_id`. Dangerous schemes (`javascript:`, `data:`), protocol-relative (`//evil.example`), backslash (`/\evil.example`), userinfo (`@`), custom ports, query/fragment strings, and mismatched invoice IDs fail closed without rendering an unsafe link.
   - `<c-paymos.problem-alert>` validates RFC 9457 `type` URIs strictly against the Paymos error-docs allowlist (falling back to `"about:blank"`), scrubs secrets from `title`, `detail`, `code`, and field errors, and never exposes raw exception strings or stack traces.

2. **Django Webhook View & Replay Store (`views.py`, `webhook.py`):**
   - Deterministic pre-body preflight order: `405` (non-`POST` / method override, `Allow: POST`) -> `413` (`Content-Length > 1 MiB`) -> `415` (non-`identity` `Content-Encoding` / non-UTF-8-JSON `Content-Type`) -> `400` (malformed URL `%XX` / `%00..%1F` / `%7F` and header framing errors), emitting `Connection: close` on every pre-body rejection.
   - Bounded streaming body read capped at `<= 1 MiB` before decoding.
   - Branchless constant-time dual-secret HMAC-SHA256 `X-Webhook-Signature` verification returning uniform `403 Forbidden` BEFORE consulting the replay store.
   - Thread-safe binary min-heap `InMemoryWebhookReplayStore` with 128-bit lease ownership tokens, out-of-order `now_seconds` eviction accuracy, and non-evictable active in-flight leases.
   - Optional monotonic 9-state reconciler wiring suppresses fulfillment hooks whenever `not reconcile_result.applied`; throwing hooks release in-flight leases and return scrubbed `503 Service Unavailable` with `Retry-After: 5`.

3. **Strictly `O(N)` Fail-Closed Secret Redactor (`redactor.py`):**
   - Single-pass linear-time nested SGR/CSI collapsing (20,000+ depth, fail-closed past 65,536), embedded 2-byte ESC / nF inside CSI, re-fused 2-byte ESC finals across non-SGR CSI/OSC/DCS/APC/PM/SOS/nF, and VT500-aborted control strings.
   - Header-boundary `Authorization:` / `Proxy-Authorization:` tracker with brace/bracket depth accounting avoids mid-sentence prose false positives while keeping multi-scheme continuations active, preserves `WWW-Authenticate` and JSON sibling Zero-FP, and exempts domain plural key `"tokens"` from sensitive-key wiping.
   - `redact_object` uses cycle tracking (`"[Circular]"`), depth-scoped diamond-DAG memoization (`O(V + E)`), and a `10_000`-node fail-closed cap.

4. **DNS-Pinned SSRF & TLS Transport (`ssrf.py`, `client.py`):**
   - Single canonical API origin `https://api.paymos.io` over TLS 1.2+ (`CERT_REQUIRED`, `check_hostname=True`, SNI) with zero redirects and ignored environment proxies.
   - DNS resolved once per attempt; every candidate IP is checked before connecting directly to the pinned IP (IPv6 allowlist-first `2000::/3` minus 9 IANA special-purpose subranges; full IPv4 non-global denylist including `192.88.99.0/24`; zone IDs `%` and bracketed IPv4 rejected).
   - Monotonic wall-clock Slowloris deadline socket proxy and `<= 1 MiB` raw + decompressed response cap.
