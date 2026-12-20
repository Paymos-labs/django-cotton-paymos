"""Live Django + real django-cotton E2E tests for all 5 <c-paymos.*> components and PaymosWebhookView."""

from __future__ import annotations

import atexit
import http.client
import io
import json
import tempfile
import threading
from pathlib import Path
from typing import Any
from wsgiref.simple_server import WSGIRequestHandler, make_server

import pytest

django = pytest.importorskip("django")
django_cotton = pytest.importorskip("django_cotton")

from django.conf import settings

_TMP_TEMPLATE_DIR = tempfile.TemporaryDirectory(prefix="paymos_cotton_e2e_")
atexit.register(_TMP_TEMPLATE_DIR.cleanup)
_TMP_TEMPLATE_PATH = Path(_TMP_TEMPLATE_DIR.name)

if not settings.configured:
    settings.configure(
        DEBUG=False,
        SECRET_KEY="django-cotton-paymos-unit-test-key",
        ALLOWED_HOSTS=["testserver", "localhost", "127.0.0.1"],
        INSTALLED_APPS=[
            "django.contrib.contenttypes",
            "django_cotton",
            "django_cotton_paymos",
        ],
        TEMPLATES=[
            {
                "BACKEND": "django.template.backends.django.DjangoTemplates",
                "DIRS": [str(_TMP_TEMPLATE_PATH)],
                "APP_DIRS": False,
                "OPTIONS": {
                    "loaders": [
                        "django_cotton.cotton_loader.Loader",
                        "django.template.loaders.filesystem.Loader",
                        "django.template.loaders.app_directories.Loader",
                    ],
                    "builtins": [
                        "django_cotton.templatetags.cotton",
                    ],
                },
            }
        ],
        MIDDLEWARE=[],
        DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}},
    )
    django.setup()

from django.core.handlers.wsgi import WSGIHandler
from django.template.loader import render_to_string
from django.test import RequestFactory
from django.urls import path

from django_cotton_paymos.catalog import PROBLEM_CONTENT_TYPE
from django_cotton_paymos.problem import FieldError, build_problem_details
from django_cotton_paymos.reconciler import PaymosInvoiceState, sanitize_invoice_state
from django_cotton_paymos.redactor import REDACTED
from django_cotton_paymos.views import (
    PaymosWebhookView,
    _DEFAULT_REPLAY_STORE,
    make_paymos_webhook_view,
    paymos_webhook_view,
)
from django_cotton_paymos.webhook import (
    InMemoryWebhookReplayStore,
    build_webhook_signature_header,
)

_WH_PREFIX = "whsec" + "_"
_SK_TEST = "sk_" + "test_"
_PK_TEST = "pk_" + "test_"
_RK_TEST = "rk_" + "test_"
WH_SECRET = _WH_PREFIX + "django_e2e_primary_01"
WH_PREV = _WH_PREFIX + "django_e2e_prev_02"


_RENDER_COUNTER = 0


def _render_cotton(template_src: str, ctx: dict[str, Any] | None = None) -> str:
    global _RENDER_COUNTER
    _RENDER_COUNTER += 1
    fname = f"case_{_RENDER_COUNTER}.html"
    (_TMP_TEMPLATE_PATH / fname).write_text(template_src, encoding="utf-8")
    return render_to_string(fname, ctx or {})


def test_live_django_cotton_checkout_button_and_xss_fail_closed() -> None:
    html_ok = _render_cotton(
        '<c-paymos.checkout-button invoice-id="inv_live1" checkout-url="https://checkout.paymos.io/invoice/inv_live1" label="Pay $10" />'
    )
    assert 'href="https://checkout.paymos.io/invoice/inv_live1"' in html_ok
    assert 'rel="noopener noreferrer"' in html_ok
    assert "Pay $10" in html_ok

    # XSS & malicious URLs MUST fail closed without emitting any <a href=...>
    btn_secret = _SK_TEST + "secretbtn1"
    html_js = _render_cotton(
        '<c-paymos.checkout-button invoice-id="inv_live1" :checkout-url="bad_url" :label="bad_label" />',
        {
            "bad_url": "javascript:alert(1)",
            "bad_label": f'<script>alert("xss")</script> {btn_secret}',
        },
    )
    assert "<a " not in html_js
    assert "javascript:" not in html_js
    assert "<script>" not in html_js
    assert btn_secret not in html_js
    assert 'aria-disabled="true"' in html_js

    html_mismatch = _render_cotton(
        '<c-paymos.checkout-button invoice-id="inv_live1" checkout-url="https://checkout.paymos.io/invoice/inv_other" />'
    )
    assert "<a " not in html_mismatch


def test_live_django_cotton_invoice_status_and_payment_card_xaut_gold_backed() -> None:
    inv = sanitize_invoice_state(
        {
            "invoice_id": "inv_xaut1",
            "status": "awaiting_payment",
            "is_final": False,
            "is_test": True,
            "payment_url": "https://pay.paymos.io/i/inv_xaut1",
            "expires_at": 1700000900,
            "payment": {"expected": "0.125000", "currency": "XAUT", "network": "ERC20", "chain_id": 1},
        }
    )

    html_status = _render_cotton('<c-paymos.invoice-status :invoice="inv" />', {"inv": inv})
    assert 'data-paymos-status="awaiting_payment"' in html_status
    assert "0.125000 XAUT" in html_status
    assert "Gold-backed" in html_status
    assert "Ethereum (ERC20)" in html_status
    assert "Sandbox" in html_status

    card_secret = _SK_TEST + "cardleak1"
    html_card = _render_cotton(
        '<c-paymos.payment-card :invoice="inv" :title="card_title" />',
        {"inv": inv, "card_title": f"<b>Gold Checkout</b> {card_secret}"},
    )
    assert 'href="https://pay.paymos.io/i/inv_xaut1"' in html_card
    assert 'rel="noopener noreferrer"' in html_card
    assert "Gold-backed asset (ERC20)" in html_card
    assert "stablecoin" not in html_card.lower()
    assert 'datetime="2023-11-14T22:28:20Z"' in html_card
    assert "<b>Gold Checkout</b>" not in html_card
    assert "&lt;b&gt;Gold Checkout&lt;/b&gt;" in html_card
    assert card_secret not in html_card
    assert REDACTED in html_card


def test_live_django_cotton_network_badges() -> None:
    html_dep = _render_cotton('<c-paymos.network-badges mode="deposit" :show-chain-id="True" />')
    assert 'data-paymos-count="13"' in html_dep
    assert 'data-paymos-network="NEAR"' in html_dep
    assert 'data-paymos-network="SUI"' in html_dep
    assert "Deposit only" in html_dep
    assert "728126428" in html_dep
    assert "-239" in html_dep

    html_wd = _render_cotton('<c-paymos.network-badges mode="withdrawal" />')
    assert 'data-paymos-count="11"' in html_wd
    assert 'data-paymos-network="NEAR"' not in html_wd
    assert 'data-paymos-network="SUI"' not in html_wd


def test_live_django_cotton_problem_alert_xss_secret_scrub_and_about_blank() -> None:
    t_sec = _SK_TEST + "title99"
    d_sec = _PK_TEST + "detail99"
    e_sec = _RK_TEST + "err99"
    # Untrusted type URI -> "about:blank", secrets scrubbed, XSS auto-escaped
    html_bad = _render_cotton(
        '<c-paymos.problem-alert :problem="prob" />',
        {
            "prob": {
                "status": 422,
                "type": "https://evil.example/phish",
                "title": f"<img src=x onerror=alert(1)> {t_sec}",
                "detail": f"Token leaked {d_sec} <script>evil()</script>",
                "code": "validation_failed",
                "errors": [{"field": "amount", "message": f"Invalid <b>val</b> {e_sec}"}],
            }
        },
    )
    assert 'data-paymos-type="about:blank"' in html_bad
    assert "https://evil.example" not in html_bad
    assert "<a " not in html_bad
    assert "<img " not in html_bad
    assert "<script>" not in html_bad
    assert "<b>val</b>" not in html_bad
    assert t_sec not in html_bad
    assert d_sec not in html_bad
    assert e_sec not in html_bad
    assert REDACTED in html_bad

    # Valid Paymos error docs URI renders safe link
    ok_prob = build_problem_details(
        400,
        code="invalid_amount",
        detail="Amount format invalid.",
        errors=[FieldError(field="amount", message="Use decimal string.")],
    )
    html_ok = _render_cotton('<c-paymos.problem-alert :problem="prob" />', {"prob": ok_prob})
    assert 'href="https://paymos.io/docs/errors/codes#invalid_amount"' in html_ok
    assert 'rel="noopener noreferrer"' in html_ok


def test_live_django_webhook_view_preflight_streaming_403_reconciler_and_503() -> None:
    rf = RequestFactory()
    replay_store = InMemoryWebhookReplayStore()
    state_db: dict[str, PaymosInvoiceState] = {}
    paid_events: list[str] = []
    fail_mode = {"throw": False}

    hook_boom_sec = _SK_TEST + "django_hook_boom"

    def on_settled(ev: Any, inv: PaymosInvoiceState, ctx: Any) -> None:
        if fail_mode["throw"]:
            raise RuntimeError(f"secret {hook_boom_sec}")
        paid_events.append(f"{ev.event_id}:{inv.status}")

    view = make_paymos_webhook_view(
        webhook_secret=WH_SECRET,
        previous_webhook_secret=WH_PREV,
        environment="sandbox",
        replay_store=replay_store,
        now_seconds=1700000000,
        get_invoice_state=lambda iid, _t: state_db.get(iid),
        save_invoice_state=lambda st, _ev, _ctx: state_db.__setitem__(st.invoice_id, st),
        on_invoice_settled=on_settled,
    )

    # 1. Pre-body 405 + Allow: POST + PEP 3333 WSGI hop-by-hop stripped (no Connection header)
    r405 = view(rf.get("/webhooks/paymos/"))
    assert r405.status_code == 405
    assert r405["Allow"] == "POST"
    assert "Connection" not in r405
    assert r405["Content-Type"] == PROBLEM_CONTENT_TYPE
    assert r405["X-Content-Type-Options"] == "nosniff"
    assert r405["Cache-Control"] == "no-store"

    # 2. Pre-body 415 Content-Type (hop-by-hop stripped for PEP 3333 WSGI)
    r415 = view(rf.post("/webhooks/paymos/", data=b"{}", content_type="text/plain"))
    assert r415.status_code == 415 and "Connection" not in r415

    # 3. Pre-body 400 malformed URL %ZZ (hop-by-hop stripped for PEP 3333 WSGI)
    req_bad_url = rf.post("/webhooks/paymos/", data=b"{}", content_type="application/json")
    req_bad_url.META["RAW_URI"] = "/webhooks/paymos/?q=%ZZ"
    r400_u = view(req_bad_url)
    assert r400_u.status_code == 400 and "Connection" not in r400_u

    # 4. Bounded streaming > max_body_bytes stops reading and returns 413 (hop-by-hop stripped)
    small_view = make_paymos_webhook_view(
        webhook_secret=WH_SECRET,
        max_body_bytes=64,
        now_seconds=1700000000,
    )
    class _SpyBoundedStream:
        def __init__(self, data: bytes) -> None:
            self._buf = io.BytesIO(data)
            self.bytes_read = 0

        def read(self, n: int = -1) -> bytes:
            chunk = self._buf.read(n)
            self.bytes_read += len(chunk)
            return chunk

    spy_stream = _SpyBoundedStream(b"x" * 200)
    req_stream = rf.post("/webhooks/paymos/", data=b"{}", content_type="application/json")
    req_stream.META["CONTENT_TYPE"] = "application/json"
    req_stream.META.pop("CONTENT_LENGTH", None)
    req_stream.META["HTTP_TRANSFER_ENCODING"] = "chunked"
    req_stream.META["wsgi.input"] = spy_stream
    if hasattr(req_stream, "_body"):
        delattr(req_stream, "_body")
    r413_stream = small_view(req_stream)
    assert r413_stream.status_code == 413 and "Connection" not in r413_stream
    assert spy_stream.bytes_read <= 65

    # 5. 403 invalid signature checked BEFORE replay store
    payload = {
        "event_id": "evt_dj_1",
        "event_type": "invoice.paid",
        "version": 1,
        "occurred_at": 1700000000,
        "data": {"invoice_id": "inv_dj1", "status": "paid", "is_final": True, "is_test": True},
    }
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    r403 = view(
        rf.post(
            "/webhooks/paymos/",
            data=raw,
            content_type="application/json",
            HTTP_X_WEBHOOK_SIGNATURE="t=1700000000,v1=" + ("f" * 64),
        )
    )
    assert r403.status_code == 403
    assert replay_store.size == 0

    # 6. Throwing hook -> scrubbed 503 + Retry-After: 5 + lease released
    sig = build_webhook_signature_header(raw, 1700000000, WH_PREV)
    fail_mode["throw"] = True
    r503 = view(
        rf.post(
            "/webhooks/paymos/",
            data=raw,
            content_type="application/json",
            HTTP_X_WEBHOOK_SIGNATURE=sig,
        )
    )
    assert r503.status_code == 503
    assert r503["Retry-After"] == "5"
    assert hook_boom_sec.encode("utf-8") not in r503.content
    assert replay_store.in_flight_count == 0

    # 7. Retry after lease release succeeds and updates state_db
    fail_mode["throw"] = False
    state_db.clear()
    r200 = view(
        rf.post(
            "/webhooks/paymos/",
            data=raw,
            content_type="application/json",
            HTTP_X_WEBHOOK_SIGNATURE=sig,
        )
    )
    assert r200.status_code == 200
    assert paid_events == ["evt_dj_1:paid"]
    assert state_db["inv_dj1"].status == "paid"

    # 8. Replay returns 409 Conflict
    r409 = view(
        rf.post(
            "/webhooks/paymos/",
            data=raw,
            content_type="application/json",
            HTTP_X_WEBHOOK_SIGNATURE=sig,
        )
    )
    assert r409.status_code == 409


def test_c1_default_replay_store_and_c2_real_wsgiref_pep3333_raw_tcp(monkeypatch: pytest.MonkeyPatch) -> None:
    """Prove [C1] default paymos_webhook_view & PaymosWebhookView.as_view() share replay protection,
    and [C2] real PEP 3333 wsgiref + Django WSGIHandler NEVER crashes with AssertionError on 405/413/415/400!
    """
    _DEFAULT_REPLAY_STORE.clear()
    rf = RequestFactory()

    # C1a: PaymosWebhookView.as_view() without explicit replay_store enforces replay across requests
    default_cbv = PaymosWebhookView.as_view(
        webhook_secret=WH_SECRET,
        environment="sandbox",
        now_seconds=1700000100,
    )
    payload_c1 = {
        "event_id": "evt_c1_default_cbv",
        "event_type": "invoice.paid",
        "version": 1,
        "occurred_at": 1700000100,
        "data": {"invoice_id": "inv_c1_1", "status": "paid", "is_final": True, "is_test": True},
    }
    raw_c1 = json.dumps(payload_c1, separators=(",", ":")).encode("utf-8")
    sig_c1 = build_webhook_signature_header(raw_c1, 1700000100, WH_SECRET)

    first = default_cbv(
        rf.post("/webhooks/paymos/", data=raw_c1, content_type="application/json", HTTP_X_WEBHOOK_SIGNATURE=sig_c1)
    )
    second = default_cbv(
        rf.post("/webhooks/paymos/", data=raw_c1, content_type="application/json", HTTP_X_WEBHOOK_SIGNATURE=sig_c1)
    )
    assert first.status_code == 200
    assert second.status_code == 409

    # C1b + C2: Real wsgiref.simple_server + Django WSGIHandler over live raw TCP socket!
    import sys
    import types

    urlconf_mod = types.ModuleType("_paymos_wsgiref_test_urls")
    wsgiref_view = PaymosWebhookView.as_view(
        webhook_secret=WH_SECRET,
        environment="sandbox",
        now_seconds=1700000200,
        max_body_bytes=512,
    )
    urlconf_mod.urlpatterns = [  # type: ignore[attr-defined]
        path("webhooks/paymos/", wsgiref_view),
        path("webhooks/default/", paymos_webhook_view),
    ]
    monkeypatch.setitem(sys.modules, "_paymos_wsgiref_test_urls", urlconf_mod)
    monkeypatch.setattr(settings, "ROOT_URLCONF", "_paymos_wsgiref_test_urls", raising=False)
    monkeypatch.setattr(settings, "PAYMOS_WEBHOOK_SECRET", WH_SECRET, raising=False)
    monkeypatch.setattr(settings, "PAYMOS_WEBHOOK_ENVIRONMENT", "sandbox", raising=False)

    from django.urls import clear_url_caches

    clear_url_caches()

    class _SilentWSGIHandler(WSGIRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

    wsgi_app = WSGIHandler()
    httpd = make_server("127.0.0.1", 0, wsgi_app, handler_class=_SilentWSGIHandler)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()

    try:
        def _send(method: str, target: str, body: bytes = b"", headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], bytes]:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn.request(method, target, body=body if body else None, headers=headers or {})
                resp = conn.getresponse()
                data = resp.read()
                return resp.status, {k.lower(): v for k, v in resp.getheaders()}, data
            finally:
                conn.close()

        # 405 Method Not Allowed MUST NOT crash wsgiref with 500 AssertionError!
        st405, hdrs405, _ = _send("GET", "/webhooks/paymos/")
        assert st405 == 405 and hdrs405.get("allow") == "POST"

        # 413 Payload Too Large MUST NOT crash wsgiref with 500!
        st413, _, _ = _send(
            "POST",
            "/webhooks/paymos/",
            body=b"{" + (b"a" * 700) + b"}",
            headers={"Content-Type": "application/json"},
        )
        assert st413 == 413

        # 415 Unsupported Media Type MUST NOT crash wsgiref with 500!
        st415, _, _ = _send(
            "POST",
            "/webhooks/paymos/",
            body=b"{}",
            headers={"Content-Type": "text/plain"},
        )
        assert st415 == 415

        # 400 Malformed URL %ZZ MUST NOT crash wsgiref with 500!
        st400, _, _ = _send(
            "POST",
            "/webhooks/paymos/?bad=%ZZ",
            body=b"{}",
            headers={"Content-Type": "application/json"},
        )
        assert st400 == 400

        # 403 Invalid signature
        payload_tcp = {
            "event_id": "evt_wsgiref_1",
            "event_type": "invoice.paid",
            "version": 1,
            "occurred_at": 1700000200,
            "data": {"invoice_id": "inv_tcp1", "status": "paid", "is_final": True, "is_test": True},
        }
        raw_tcp = json.dumps(payload_tcp, separators=(",", ":")).encode("utf-8")
        st403, _, _ = _send(
            "POST",
            "/webhooks/paymos/",
            body=raw_tcp,
            headers={
                "Content-Type": "application/json",
                "X-Webhook-Signature": "t=1700000200,v1=" + ("0" * 64),
            },
        )
        assert st403 == 403

        # 200 Valid delivery followed by 409 Replay over real wsgiref TCP!
        sig_tcp = build_webhook_signature_header(raw_tcp, 1700000200, WH_SECRET)
        st200, _, _ = _send(
            "POST",
            "/webhooks/paymos/",
            body=raw_tcp,
            headers={"Content-Type": "application/json", "X-Webhook-Signature": sig_tcp},
        )
        assert st200 == 200

        st409, _, _ = _send(
            "POST",
            "/webhooks/paymos/",
            body=raw_tcp,
            headers={"Content-Type": "application/json", "X-Webhook-Signature": sig_tcp},
        )
        assert st409 == 409

        # paymos_webhook_view default singleton replay check with fresh timestamp
        import time

        now_ts = int(time.time())
        payload_def = {
            "event_id": "evt_paymos_default_view_1",
            "event_type": "invoice.paid",
            "version": 1,
            "occurred_at": now_ts,
            "data": {"invoice_id": "inv_def1", "status": "paid", "is_final": True, "is_test": True},
        }
        raw_def = json.dumps(payload_def, separators=(",", ":")).encode("utf-8")
        sig_def = build_webhook_signature_header(raw_def, now_ts, WH_SECRET)
        st_def1, _, _ = _send(
            "POST",
            "/webhooks/default/",
            body=raw_def,
            headers={"Content-Type": "application/json", "X-Webhook-Signature": sig_def},
        )
        st_def2, _, _ = _send(
            "POST",
            "/webhooks/default/",
            body=raw_def,
            headers={"Content-Type": "application/json", "X-Webhook-Signature": sig_def},
        )
        assert st_def1 == 200
        assert st_def2 == 409
    finally:
        httpd.shutdown()
        httpd.server_close()
        t.join(timeout=2.0)
        clear_url_caches()
        _DEFAULT_REPLAY_STORE.clear()
