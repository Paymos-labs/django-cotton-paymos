# Changelog

All notable changes to `django-cotton-paymos` are documented in this file.

## [Unreleased]

## [1.0.3] - 2027-01-01

- fix(plugins): add missing CIs, restore 4 PyPI auto-triggers, harden 21 lockfile-less JS/TS workflows

## [1.0.2] - 2026-12-31

- fix(ecosystem): align version and workflow_dispatch assertions in django-cotton-paymos and matplotlib-paymos

## [1.0.1] - 2026-12-31

- fix(ecosystem): align mirror keys with repo names and fix conformance/version tests in 5 mirrors

## [1.0.0] - 2026-12-20

### Added
- Five drop-in [Django Cotton](https://django-cotton.com) UI components under `templates/cotton/paymos/`:
  - `<c-paymos.checkout-button>` with strict Hosted Checkout URL allowlist (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`), mandatory `invoice_id` binding, and `rel="noopener noreferrer"`.
  - `<c-paymos.invoice-status>` covering all 9 canonical wire invoice states with automatic secret redaction.
  - `<c-paymos.payment-card>` displaying checkout amount, currency, network, expiry, and safe CTA, explicitly classifying `XAUT` as gold-backed (separate from `USDT`/`USDC`/`USD1`/`DAI` stablecoins).
  - `<c-paymos.network-badges>` displaying the 13 deposit networks vs. 11 withdrawal/Payment Channel networks with `NEAR` and `SUI` explicitly marked deposit-only.
  - `<c-paymos.problem-alert>` rendering scrubbed RFC 9457 `ProblemDetails` with strict `type` URI allowlist (`"about:blank"` fallback) and Django template auto-escaping.
- Hardened Django webhook view (`PaymosWebhookView`, `paymos_webhook_view`, `make_paymos_webhook_view`) with pre-body preflight (`405 -> 413 -> 415 -> 400`, `Connection: close`), bounded `<= 1 MiB` streaming body read, constant-time dual-secret HMAC-SHA256 verification (`403` before replay store), thread-safe binary min-heap `InMemoryWebhookReplayStore`, monotonic 9-state reconciler integration, and RFC 9457 `application/problem+json; charset=utf-8` responses.
- Zero-dependency Python 3.10+ core (`catalog`, `redactor`, `problem`, `signer`, `ssrf`, `reconciler`, `client`, `webhook`, `core`) usable with or without Django installed.
