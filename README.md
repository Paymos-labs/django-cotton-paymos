# django-cotton-paymos

Production-grade [Django Cotton](https://django-cotton.com) component library and zero-dependency Python 3.10+ toolkit for [Paymos](https://paymos.io) Merchant API v1.

- **Drop-in Django Cotton components (`<c-paymos.*>`):** Hosted Checkout button, 9-state invoice status badge, payment summary card, deposit/withdrawal network badges, and RFC 9457 Problem Details alert.
- **Hardened Django webhook endpoint (`PaymosWebhookView` / `paymos_webhook_view`):** Pre-body preflight (`405 -> 413 -> 415 -> 400`, with PEP 3333 WSGI hop-by-hop header stripping in Django and `Connection: close` in the pure-HTTP dispatcher), bounded `<= 1 MiB` streaming body read, constant-time dual-secret HMAC-SHA256 verification (`403` before replay store), thread-safe binary min-heap replay protection, and monotonic 9-state invoice reconciliation.
- **Zero-dependency Python core:** `catalog`, `redactor`, `problem`, `signer`, `ssrf`, `reconciler`, `client`, `webhook`, and `core` import and run with Python 3.10+ stdlib only — no Django or `django-cotton` required for server workers, CLI tools, or unit tests.

## Installation

Install with Django and Django Cotton:

```bash
pip install "django-cotton-paymos[django]"
```

Or install the zero-dependency Python core only:

```bash
pip install django-cotton-paymos
```

## Django Configuration

Add `django_cotton` and `django_cotton_paymos` to `INSTALLED_APPS`:

```python
INSTALLED_APPS = [
    # ...
    "django_cotton",
    "django_cotton_paymos",
]
```

Configure Django Cotton loaders according to the [Django Cotton documentation](https://django-cotton.com/docs/installation).

## Django Cotton Components

### 1. Hosted Checkout Button (`<c-paymos.checkout-button>`)

Validates `checkout_url` strictly against `https://checkout.paymos.io/invoice/{id}` or `https://pay.paymos.io/i/{id}` bound to `invoice_id`, always emits `rel="noopener noreferrer"`, and fails closed when given unsafe URLs or mismatched IDs.

```html
<c-paymos.checkout-button
    invoice-id="{{ invoice.invoice_id }}"
    checkout-url="{{ invoice.payment_url }}"
    label="Pay with Paymos"
/>
```

### 2. Invoice Status Badge (`<c-paymos.invoice-status>`)

Renders any of the 9 canonical Paymos invoice statuses (`awaiting_client`, `awaiting_payment`, `confirming`, `underpaid_waiting`, `paid`, `paid_over`, `underpaid`, `expired`, `cancelled`) alongside scrubbed amount, currency, and network metadata.

```html
<c-paymos.invoice-status
    status="{{ invoice.status }}"
    amount="{{ invoice.amount }}"
    currency="{{ invoice.currency }}"
    network="{{ invoice.payment_network }}"
    :paid-late="invoice.paid_late"
/>
```

### 3. Payment Card (`<c-paymos.payment-card>`)

Renders checkout payment details, clearly distinguishing the 4 supported stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) from gold-backed `XAUT` (`ERC20`-only, 6 decimal places), with an allowlist-verified checkout CTA.

```html
<c-paymos.payment-card
    invoice-id="{{ invoice.invoice_id }}"
    status="{{ invoice.status }}"
    amount="{{ invoice.amount }}"
    currency="{{ invoice.currency }}"
    network="{{ invoice.payment_network }}"
    checkout-url="{{ invoice.payment_url }}"
    :expires-at="invoice.expires_at"
/>
```

### 4. Network Badges (`<c-paymos.network-badges>`)

Displays the 13 supported mainnet deposit networks or 11 withdrawal / Payment Channel networks, explicitly marking `NEAR` and `SUI` as deposit-only.

```html
<c-paymos.network-badges mode="deposit" currency="USDC" />
<c-paymos.network-badges mode="withdrawal" currency="USDT" />
```

### 5. RFC 9457 Problem Alert (`<c-paymos.problem-alert>`)

Validates `type` URIs strictly against the [Paymos Error Codes](https://paymos.io/docs/errors/codes) allowlist (falling back to `"about:blank"`), redacts any accidental secret tokens, and uses Django auto-escaping with zero `|safe` output.

```html
<c-paymos.problem-alert :problem="problem_details" />
```

## Django Webhook View

Wire `make_paymos_webhook_view` or subclass `PaymosWebhookView` in `urls.py`:

```python
import os
from django.urls import path
from django_cotton_paymos.views import make_paymos_webhook_view
from django_cotton_paymos.webhook import InMemoryWebhookReplayStore

replay_store = InMemoryWebhookReplayStore()

def on_invoice_settled(event, invoice, ctx):
    # Idempotent order fulfillment — suppressed automatically if reconciliation did not apply
    ...

urlpatterns = [
    path(
        "webhooks/paymos/",
        make_paymos_webhook_view(
            webhook_secret=os.environ["PAYMOS_WEBHOOK_SECRET"],
            previous_webhook_secret=os.environ.get("PAYMOS_WEBHOOK_PREVIOUS_SECRET"),
            environment="live",
            replay_store=replay_store,
            on_invoice_settled=on_invoice_settled,
        ),
        name="paymos-webhook",
    ),
]
```

> **Multi-worker replay protection:** `paymos_webhook_view` and `PaymosWebhookView.as_view()` share a process-wide thread-safe `InMemoryWebhookReplayStore` by default for single-process deployments. In multi-worker or multi-instance deployments (Gunicorn, uWSGI, ASGI clusters), pass a shared Django cache or database-backed replay store via `replay_store=` or `settings.PAYMOS_WEBHOOK_REPLAY_STORE`.

## Pure-Python Merchant API Client

Production (`pk_live_*` / `rk_live_*`) and Sandbox (`pk_test_*` / `rk_test_*`) share the single canonical host `https://api.paymos.io`:

```python
import os
from django_cotton_paymos import PaymosClient

client = PaymosClient(
    api_key=os.environ["PAYMOS_PAYMENT_KEY"],
    api_secret=os.environ["PAYMOS_PAYMENT_SECRET"],
)

invoice = client.create_invoice(
    project_id="prj_example",
    amount="49.99",
    currency="USD",
    external_order_id="order-1001",
)
```

## Documentation & Resources

- [Paymos Platform](https://paymos.io)
- [Paymos API Documentation](https://paymos.io/docs/overview)
- [Paymos Error Codes](https://paymos.io/docs/errors/codes)
- [Security Policy](SECURITY.md)

## License

MIT — see [LICENSE](LICENSE).
