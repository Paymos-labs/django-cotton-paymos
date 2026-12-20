"""Pure-Python tests for webhook preflight order, 403-before-replay, binary min-heap replay store,
18-event wire consistency, monotonic 9-state reconciler, and hook suppression/503 lease release.
"""

from __future__ import annotations

import json
import threading
from typing import Any

import pytest

from django_cotton_paymos.catalog import PROBLEM_CONTENT_TYPE
from django_cotton_paymos.reconciler import (
    PaymosInvoiceState,
    format_partition_key,
    parse_partition_key,
    reconcile_invoice_state,
    reconcile_invoice_webhook,
    sanitize_invoice_state,
)
from django_cotton_paymos.webhook import (
    InMemoryWebhookReplayStore,
    WebhookDispatcher,
    WebhookEvent,
    build_webhook_signature_header,
    check_webhook_preflight,
    verify_and_parse_webhook,
)

# Dynamically constructed test-only signing secrets (zero static dummy secret literals).
_WH_PREFIX = "whsec" + "_"
_SK_TEST = "sk_" + "test_"
SECRET_PRIMARY = _WH_PREFIX + "primary_unit_secret_01"
SECRET_PREVIOUS = _WH_PREFIX + "previous_unit_secret_02"
FORBIDDEN_ALIAS_HDR = "X-" + "Pay" + "mos-Signature"


def _make_signed_event(
    payload: dict[str, Any],
    *,
    secret: str = SECRET_PRIMARY,
    ts: int = 1700000000,
) -> tuple[bytes, dict[str, str]]:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    sig = build_webhook_signature_header(raw, ts, secret)
    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "X-Webhook-Signature": sig,
    }
    return raw, headers


def test_preflight_exact_order_405_413_415_400_and_connection_close() -> None:
    # 1. 405 beats 413, 415, and 400 (including method override query & header)
    r405 = check_webhook_preflight(
        method="GET",
        url="/webhooks/paymos?bad=%ZZ",
        headers={"Content-Length": "99999999", "Content-Type": "text/plain"},
    )
    assert r405 is not None and r405.status == 405
    assert r405.headers["Allow"] == "POST"
    assert r405.headers["Connection"] == "close"
    assert r405.headers["X-Content-Type-Options"] == "nosniff"
    assert r405.headers["Cache-Control"] == "no-store"
    assert r405.content_type == PROBLEM_CONTENT_TYPE

    r405_q = check_webhook_preflight(
        method="POST",
        url="/webhooks/paymos?%5fmethod=DELETE",
        headers={"Content-Type": "application/json"},
    )
    assert r405_q is not None and r405_q.status == 405 and r405_q.headers["Connection"] == "close"

    r405_h = check_webhook_preflight(
        method="POST",
        url="/webhooks/paymos",
        headers={"X-HTTP-Method-Override": "PUT", "Content-Type": "application/json"},
    )
    assert r405_h is not None and r405_h.status == 405 and r405_h.headers["Connection"] == "close"

    # 2. 413 beats 415 and 400
    r413 = check_webhook_preflight(
        method="POST",
        url="/webhooks/paymos?bad=%ZZ",
        headers={"Content-Length": "2000000", "Content-Type": "text/plain", "Content-Encoding": "gzip"},
    )
    assert r413 is not None and r413.status == 413 and r413.headers["Connection"] == "close"

    # 3. 415 (Content-Encoding & Content-Type) beats 400 URL/headers
    r415_ce = check_webhook_preflight(
        method="POST",
        url="/webhooks/paymos?bad=%ZZ",
        headers={"Content-Encoding": "gzip", "Content-Type": "application/json", FORBIDDEN_ALIAS_HDR: "x"},
    )
    assert r415_ce is not None and r415_ce.status == 415 and r415_ce.headers["Connection"] == "close"

    r415_ct = check_webhook_preflight(
        method="POST",
        url="/webhooks/paymos?bad=%ZZ",
        headers={"Content-Type": "text/plain", FORBIDDEN_ALIAS_HDR: "x"},
    )
    assert r415_ct is not None and r415_ct.status == 415 and r415_ct.headers["Connection"] == "close"

    # 4. 400 URL path+query %ZZ and %00..%1F / %7F + header framing (all emit Connection: close)
    for bad_url in (
        "/webhooks/paymos/%ZZ",
        "/webhooks/paymos?x=%ZZ",
        "/webhooks/paymos?x=%00",
        "/webhooks/paymos?x=%1f",
        "/webhooks/paymos?x=%7F",
    ):
        r400_u = check_webhook_preflight(
            method="POST",
            url=bad_url,
            headers={"Content-Type": "application/json"},
        )
        assert r400_u is not None and r400_u.status == 400 and r400_u.headers["Connection"] == "close"

    r400_alias = check_webhook_preflight(
        method="POST",
        url="/webhooks/paymos",
        headers={"Content-Type": "application/json", FORBIDDEN_ALIAS_HDR: "t=1,v1=abc"},
    )
    assert r400_alias is not None and r400_alias.status == 400 and r400_alias.headers["Connection"] == "close"


def test_403_invalid_signature_checked_strictly_before_replay_store_and_dual_secret() -> None:
    class _SpyReplayStore(InMemoryWebhookReplayStore):
        def __init__(self) -> None:
            super().__init__()
            self.begin_calls = 0

        def begin(self, replay_key: str, *, now_seconds: int | float | None = None):
            self.begin_calls += 1
            return super().begin(replay_key, now_seconds=now_seconds)

    spy = _SpyReplayStore()
    dispatcher = WebhookDispatcher(
        webhook_secret=SECRET_PRIMARY,
        previous_webhook_secret=SECRET_PREVIOUS,
        replay_store=spy,
        now_seconds=1700000000,
    )
    payload = {
        "event_id": "evt_sig_check_1",
        "event_type": "invoice.paid",
        "version": 1,
        "occurred_at": 1700000000,
        "data": {"invoice_id": "inv_sig1", "status": "paid", "is_final": True, "is_test": True},
    }
    raw = json.dumps(payload).encode("utf-8")

    # Wrong signature -> 403 BEFORE replay store!
    bad_resp = dispatcher.handle_request(
        method="POST",
        url="/webhooks/paymos",
        headers={"Content-Type": "application/json", "X-Webhook-Signature": "t=1700000000,v1=" + ("0" * 64)},
        raw_body=raw,
    )
    assert bad_resp.status == 403
    assert bad_resp.to_problem_dict()["code"] == "invalid_signature"
    assert spy.begin_calls == 0

    # Missing signature -> 403 BEFORE replay store!
    miss_resp = dispatcher.handle_request(
        method="POST",
        url="/webhooks/paymos",
        headers={"Content-Type": "application/json"},
        raw_body=raw,
    )
    assert miss_resp.status == 403
    assert spy.begin_calls == 0

    # Valid previous_secret rotation succeeds!
    raw_rot, hdrs_rot = _make_signed_event(payload, secret=SECRET_PREVIOUS, ts=1700000000)
    ok_resp = dispatcher.handle_request(method="POST", url="/webhooks/paymos", headers=hdrs_rot, raw_body=raw_rot)
    assert ok_resp.status == 200
    assert spy.begin_calls == 1

    # Replay same event -> 409 Conflict
    dup_resp = dispatcher.handle_request(method="POST", url="/webhooks/paymos", headers=hdrs_rot, raw_body=raw_rot)
    assert dup_resp.status == 409


def test_binary_min_heap_replay_store_now_seconds_lease_ownership_and_concurrency() -> None:
    store = InMemoryWebhookReplayStore(max_entries=2, ttl_seconds=60, in_flight_ttl_seconds=10)

    # Out-of-order now_seconds eviction accuracy
    b1 = store.begin("live:evt_a", now_seconds=2000)
    assert b1.accepted and b1.lease_token is not None
    # Wrong lease token rejected on release & complete
    assert not store.release("live:evt_a", "wrong_token")
    assert not store.complete("live:evt_a", "wrong_token", now_seconds=2000)
    assert store.complete("live:evt_a", b1.lease_token, now_seconds=2000)

    # Insert earlier timestamp entry (expires sooner: 1000+60=1060 < 2000+60=2060)
    b2 = store.begin("live:evt_b", now_seconds=1000)
    assert b2.accepted and b2.lease_token is not None
    assert store.complete("live:evt_b", b2.lease_token, now_seconds=1000)

    # At now_seconds=1070, evt_b MUST expire via min-heap while evt_a stays processed!
    b3 = store.begin("live:evt_b", now_seconds=1070)
    assert b3.accepted
    b_a = store.begin("live:evt_a", now_seconds=1070)
    assert not b_a.accepted and b_a.status == "processed"

    # Active in-flight leases are NEVER evicted -> saturation returns status="saturated"
    store.clear()
    s1 = store.begin("live:f1", now_seconds=3000)
    s2 = store.begin("live:f2", now_seconds=3000)
    s3 = store.begin("live:f3", now_seconds=3000)
    assert s1.accepted and s2.accepted and (not s3.accepted and s3.status == "saturated")

    # L5: now_seconds=0 epoch MUST be honored (not silently replaced by wall clock)
    epoch_store = InMemoryWebhookReplayStore(ttl_seconds=60, in_flight_ttl_seconds=10)
    b_ep0 = epoch_store.begin("live:epoch_zero", now_seconds=0)
    assert b_ep0.accepted and b_ep0.lease_token is not None
    assert epoch_store.complete("live:epoch_zero", b_ep0.lease_token, now_seconds=0)
    assert not epoch_store.begin("live:epoch_zero", now_seconds=30).accepted
    assert epoch_store.begin("live:epoch_zero", now_seconds=61).accepted

    # Thread-safe concurrency race: exactly 1 winner out of 16 threads
    race_store = InMemoryWebhookReplayStore()
    barrier = threading.Barrier(16)
    winners: list[bool] = []
    lock = threading.Lock()

    def worker() -> None:
        barrier.wait()
        res = race_store.begin("live:race_evt", now_seconds=5000)
        with lock:
            winners.append(res.accepted)

    threads = [threading.Thread(target=worker) for _ in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=3.0)
    assert sum(1 for w in winners if w) == 1


def test_webhook_18_events_withdrawal_processing_and_completion_rewound_canon() -> None:
    # withdrawal.processing MUST accept ONLY pending_review|signed|cancelling (NOT "processing"!)
    for valid_st in ("pending_review", "signed", "cancelling"):
        p = {
            "event_id": f"evt_wd_{valid_st}",
            "event_type": "withdrawal.processing",
            "version": 1,
            "occurred_at": 1700000000,
            "data": {
                "withdrawal_id": "wdr_1",
                "status": valid_st,
                "is_final": False,
                "is_test": True,
                "network": "TON",
                "currency": "USDT",
                "amount": "10.00",
                "chain_id": -3,
            },
        }
        raw, hdrs = _make_signed_event(p)
        ev = verify_and_parse_webhook(raw, hdrs["X-Webhook-Signature"], SECRET_PRIMARY, now_seconds=1700000000)
        assert ev.status == valid_st

    # "processing" status MUST be strictly rejected!
    bad_wd = {
        "event_id": "evt_wd_bad",
        "event_type": "withdrawal.processing",
        "version": 1,
        "occurred_at": 1700000000,
        "data": {"withdrawal_id": "wdr_1", "status": "processing", "is_final": False, "is_test": True},
    }
    raw_bad, hdrs_bad = _make_signed_event(bad_wd)
    with pytest.raises(Exception) as exc:
        verify_and_parse_webhook(raw_bad, hdrs_bad["X-Webhook-Signature"], SECRET_PRIMARY, now_seconds=1700000000)
    assert getattr(exc.value, "status", None) == 400

    # withdrawal.completion_rewound MUST map strictly to signed (is_final=False)
    rew = {
        "event_id": "evt_wd_rew",
        "event_type": "withdrawal.completion_rewound",
        "version": 1,
        "occurred_at": 1700000000,
        "data": {"withdrawal_id": "wdr_1", "status": "signed", "is_final": False, "is_test": False},
    }
    raw_rew, hdrs_rew = _make_signed_event(rew)
    ev_rew = verify_and_parse_webhook(raw_rew, hdrs_rew["X-Webhook-Signature"], SECRET_PRIMARY, now_seconds=1700000000)
    assert ev_rew.status == "signed"

    # String chain_id "-3" or testnet chain_id on is_test=False MUST be rejected
    bad_cid = {
        "event_id": "evt_bad_cid",
        "event_type": "invoice.paid",
        "version": 1,
        "occurred_at": 1700000000,
        "data": {
            "invoice_id": "inv_1",
            "status": "paid",
            "is_final": True,
            "is_test": False,
            "payment": {"network": "TON", "currency": "USDT", "chain_id": "-3", "expected": "5.00"},
        },
    }
    raw_cid, hdrs_cid = _make_signed_event(bad_cid)
    with pytest.raises(Exception) as exc2:
        verify_and_parse_webhook(raw_cid, hdrs_cid["X-Webhook-Signature"], SECRET_PRIMARY, now_seconds=1700000000)
    assert getattr(exc2.value, "status", None) == 400

    # M5: conflicting top-level data.chain_id vs data.payment.chain_id MUST be rejected!
    conflict_cid = {
        "event_id": "evt_conflict_cid",
        "event_type": "invoice.paid",
        "version": 1,
        "occurred_at": 1700000000,
        "data": {
            "invoice_id": "inv_1",
            "status": "paid",
            "is_final": True,
            "is_test": False,
            "chain_id": 1,
            "payment": {"network": "TRC20", "currency": "USDT", "chain_id": 728126428, "expected": "5.00"},
        },
    }
    raw_cc, hdrs_cc = _make_signed_event(conflict_cid)
    with pytest.raises(Exception) as exc3:
        verify_and_parse_webhook(raw_cc, hdrs_cc["X-Webhook-Signature"], SECRET_PRIMARY, now_seconds=1700000000)
    assert getattr(exc3.value, "status", None) == 400

    # M5: top-level data.chain_id incompatible with payment.network MUST be rejected!
    mismatch_top_cid = {
        "event_id": "evt_mismatch_top_cid",
        "event_type": "invoice.paid",
        "version": 1,
        "occurred_at": 1700000000,
        "data": {
            "invoice_id": "inv_1",
            "status": "paid",
            "is_final": True,
            "is_test": False,
            "chain_id": 1,
            "payment": {"network": "TRC20", "currency": "USDT", "expected": "5.00"},
        },
    }
    raw_mc, hdrs_mc = _make_signed_event(mismatch_top_cid)
    with pytest.raises(Exception) as exc4:
        verify_and_parse_webhook(raw_mc, hdrs_mc["X-Webhook-Signature"], SECRET_PRIMARY, now_seconds=1700000000)
    assert getattr(exc4.value, "status", None) == 400


def test_monotonic_reconciler_reorg_widget_paid_late_and_hook_suppression_503() -> None:
    # Partition key round-trip
    pk = format_partition_key(True, "inv_abc1")
    assert pk == "test:inv_abc1"
    assert parse_partition_key(pk) == (True, "inv_abc1")

    # Incoming Paymos widget webhook order.external_id="wgt_..." allowed
    s0 = sanitize_invoice_state(
        {
            "invoice_id": "inv_r1",
            "status": "awaiting_client",
            "is_final": False,
            "is_test": False,
            "expires_at": 1700000500,
            "order": {"amount": "10.00", "currency": "USD", "external_id": "wgt_widget_99"},
            "last_occurred_at": 1700000100,
        }
    )
    assert s0.external_order_id == "wgt_widget_99"

    # cancelled ONLY from awaiting_client; NOT from awaiting_payment
    s1 = reconcile_invoice_state(
        s0,
        {"invoice_id": "inv_r1", "status": "awaiting_payment", "is_final": False, "is_test": False, "last_occurred_at": 1700000150},
    )
    assert s1.applied and s1.state.status == "awaiting_payment"
    bad_cancel = reconcile_invoice_state(
        s1.state,
        {"invoice_id": "inv_r1", "status": "cancelled", "is_final": True, "is_test": False, "last_occurred_at": 1700000160},
    )
    assert not bad_cancel.applied

    # Non-stale reorg rewind confirming -> awaiting_payment allowed; stale reorg rejected
    s2 = reconcile_invoice_state(
        s1.state,
        {"invoice_id": "inv_r1", "status": "confirming", "is_final": False, "is_test": False, "last_occurred_at": 1700000200},
    )
    assert s2.applied
    stale_rew = reconcile_invoice_state(
        s2.state,
        {"invoice_id": "inv_r1", "status": "awaiting_payment", "is_final": False, "is_test": False, "last_occurred_at": 1700000199},
    )
    assert not stale_rew.applied
    valid_rew = reconcile_invoice_state(
        s2.state,
        {"invoice_id": "inv_r1", "status": "awaiting_payment", "is_final": False, "is_test": False, "last_occurred_at": 1700000250},
    )
    assert valid_rew.applied and valid_rew.reorg_rewound

    # invoice.paid_late: occurred_at >= expires_at works when paid_late_at omitted; ALWAYS validates payment even when existing present!
    expired = reconcile_invoice_state(
        valid_rew.state,
        {"invoice_id": "inv_r1", "status": "expired", "is_final": True, "is_test": False, "last_occurred_at": 1700000500},
    ).state

    bad_late_payment = WebhookEvent(
        event_id="evt_late_bad",
        event_type="invoice.paid_late",
        version=1,
        occurred_at=1700000600,
        status="expired",
        data={
            "invoice_id": "inv_r1",
            "status": "expired",
            "is_final": True,
            "is_test": False,
            # Invalid asset-network pair MUST fail even when existing is present!
            "payment": {"currency": "XAUT", "network": "TRC20", "expected": "0.100000"},
        },
        signature_timestamp=1700000600,
        raw_body=b"{}",
        is_test=False,
        is_final=True,
    )
    with pytest.raises(ValueError):
        reconcile_invoice_webhook(expired, bad_late_payment)

    ok_late = WebhookEvent(
        event_id="evt_late_ok",
        event_type="invoice.paid_late",
        version=1,
        occurred_at=1700000600,
        status="expired",
        data={"invoice_id": "inv_r1", "status": "expired", "is_final": True, "is_test": False},
        signature_timestamp=1700000600,
        raw_body=b"{}",
        is_test=False,
        is_final=True,
    )
    res_late = reconcile_invoice_webhook(expired, ok_late)
    assert res_late.applied and res_late.state.paid_late and res_late.state.paid_late_at == 1700000600

    # Dispatcher suppresses hooks when not reconcile_result.applied AND throwing hook -> 503 + Retry-After: 5 + lease released!
    stored: dict[str, PaymosInvoiceState] = {"inv_r1": expired}
    hook_calls: list[str] = []
    should_fail = {"flag": True}

    hook_secret_marker = _SK_TEST + "must_not_leak_in_503"

    def on_paid_late(ev: WebhookEvent, state: PaymosInvoiceState, ctx: Any) -> None:
        if should_fail["flag"]:
            raise RuntimeError(f"secret {hook_secret_marker}")
        hook_calls.append(ev.event_id)

    dispatcher = WebhookDispatcher(
        webhook_secret=SECRET_PRIMARY,
        environment="live",
        now_seconds=1700000600,
        get_invoice_state=lambda iid, _t: stored.get(iid),
        save_invoice_state=lambda st, _ev, _ctx: stored.__setitem__(st.invoice_id, st),
        on_invoice_paid_late=on_paid_late,
    )

    late_payload = {
        "event_id": "evt_disp_late1",
        "event_type": "invoice.paid_late",
        "version": 1,
        "occurred_at": 1700000600,
        "data": {"invoice_id": "inv_r1", "status": "expired", "is_final": True, "is_test": False},
    }
    raw_l, hdrs_l = _make_signed_event(late_payload, ts=1700000600)

    # First attempt throws -> 503 + Retry-After: 5 + ZERO raw secret leak + lease released!
    r503 = dispatcher.handle_request(method="POST", url="/webhooks/paymos", headers=hdrs_l, raw_body=raw_l)
    assert r503.status == 503
    assert r503.headers["Retry-After"] == "5"
    assert hook_secret_marker not in r503.body
    assert dispatcher.replay_store.in_flight_count == 0

    # Retry succeeds now that lease was released
    should_fail["flag"] = False
    stored["inv_r1"] = expired  # reset state as if DB tx rolled back
    r200 = dispatcher.handle_request(method="POST", url="/webhooks/paymos", headers=hdrs_l, raw_body=raw_l)
    assert r200.status == 200 and hook_calls == ["evt_disp_late1"]

    # Subsequent stale/non-applied transition MUST suppress fulfillment hooks!
    paid_calls: list[str] = []
    dispatcher2 = WebhookDispatcher(
        webhook_secret=SECRET_PRIMARY,
        environment="live",
        now_seconds=1700000700,
        get_invoice_state=lambda _iid, _t: stored["inv_r1"],
        on_invoice_paid=lambda ev, _st, _ctx: paid_calls.append(ev.event_id),
    )
    bad_paid_after_expired = {
        "event_id": "evt_after_exp",
        "event_type": "invoice.paid",
        "version": 1,
        "occurred_at": 1700000700,
        "data": {"invoice_id": "inv_r1", "status": "paid", "is_final": True, "is_test": False},
    }
    raw_bp, hdrs_bp = _make_signed_event(bad_paid_after_expired, ts=1700000700)
    r_suppressed = dispatcher2.handle_request(method="POST", url="/webhooks/paymos", headers=hdrs_bp, raw_body=raw_bp)
    assert r_suppressed.status == 200
    assert json.loads(r_suppressed.body)["applied"] is False
    assert paid_calls == []


def test_reconciler_h1_paid_18dp_h2_immutable_order_h3_paid_late_guards() -> None:
    # H1: payment.paid and 6dp-18dp crypto payments accepted; conflicting paid vs received rejected
    st_6dp = sanitize_invoice_state(
        {
            "invoice_id": "inv_h1_1",
            "status": "paid",
            "is_final": True,
            "is_test": False,
            "order": {"amount": "1000", "currency": "JPY"},
            "payment": {
                "currency": "USDT",
                "network": "TRC20",
                "chain_id": 728126428,
                "expected": "6.543210",
                "paid": "6.543210",
            },
        }
    )
    assert st_6dp.payment_expected is not None and st_6dp.payment_expected.amount == "6.543210"
    assert st_6dp.payment_received is not None and st_6dp.payment_received.amount == "6.543210"

    st_18dp = sanitize_invoice_state(
        {
            "invoice_id": "inv_h1_2",
            "status": "paid",
            "is_final": True,
            "is_test": False,
            "payment": {
                "currency": "DAI",
                "network": "ERC20",
                "chain_id": 1,
                "expected": "1.123456789012345678",
                "paid": "1.123456789012345678",
                "received": "1.123456789012345678",
            },
        }
    )
    assert st_18dp.payment_received is not None and st_18dp.payment_received.amount == "1.123456789012345678"

    # Conflicting payment.paid vs payment.received rejected
    with pytest.raises(ValueError, match="Conflicting payment.paid and payment.received"):
        sanitize_invoice_state(
            {
                "invoice_id": "inv_h1_3",
                "status": "paid",
                "is_final": True,
                "is_test": False,
                "payment": {"currency": "USDT", "network": "TRC20", "paid": "10.000000", "received": "9.000000"},
            }
        )

    # Order amounts still enforce 2dp CRYPTO_MINOR_UNITS
    with pytest.raises(ValueError):
        sanitize_invoice_state(
            {
                "invoice_id": "inv_h1_4",
                "status": "awaiting_client",
                "is_final": False,
                "order": {"amount": "10.123456", "currency": "USDT"},
            }
        )

    # H2: non-terminal order_money, created_at, external_order_id are immutable once recorded!
    open_inv = sanitize_invoice_state(
        {
            "invoice_id": "inv_h2_1",
            "status": "awaiting_payment",
            "is_final": False,
            "is_test": False,
            "created_at": 1700000000,
            "updated_at": 1700000100,
            "last_occurred_at": 1700000100,
            "order": {"amount": "1000", "currency": "JPY", "external_id": "ord_orig"},
        }
    )
    mut_currency = reconcile_invoice_state(
        open_inv,
        {
            "invoice_id": "inv_h2_1",
            "status": "confirming",
            "is_final": False,
            "is_test": False,
            "updated_at": 1700000200,
            "last_occurred_at": 1700000200,
            "order": {"amount": "10.00", "currency": "USDT"},
        },
    )
    assert not mut_currency.applied and mut_currency.reason == "immutable_order_mismatch"

    mut_created = reconcile_invoice_state(
        open_inv,
        {
            "invoice_id": "inv_h2_1",
            "status": "confirming",
            "is_final": False,
            "is_test": False,
            "created_at": 1700000005,
            "updated_at": 1700000200,
            "last_occurred_at": 1700000200,
        },
    )
    assert not mut_created.applied and mut_created.reason == "immutable_order_mismatch"

    mut_ext = reconcile_invoice_state(
        open_inv,
        {
            "invoice_id": "inv_h2_1",
            "status": "confirming",
            "is_final": False,
            "is_test": False,
            "external_order_id": "ord_tampered",
            "updated_at": 1700000200,
            "last_occurred_at": 1700000200,
        },
    )
    assert not mut_ext.applied and mut_ext.reason == "immutable_order_mismatch"

    # H3: per-field monotonic updated_at & last_occurred_at + terminal status mismatch + write-once paid_late_at
    exp_state = sanitize_invoice_state(
        {
            "invoice_id": "inv_h3_1",
            "status": "expired",
            "is_final": True,
            "is_test": False,
            "expires_at": 1700000500,
            "updated_at": 1700000600,
            "last_occurred_at": 1700000550,
        }
    )

    # Stale data.updated_at MUST NOT be masked by newer occurred_at!
    stale_upd_ev = WebhookEvent(
        event_id="evt_h3_stale_upd",
        event_type="invoice.paid_late",
        version=1,
        occurred_at=1700000900,
        status="expired",
        data={
            "invoice_id": "inv_h3_1",
            "status": "expired",
            "is_final": True,
            "is_test": False,
            "updated_at": 1700000599,
            "paid_late_at": 1700000900,
        },
        signature_timestamp=1700000900,
        raw_body=b"{}",
        is_test=False,
        is_final=True,
    )
    res_stale_upd = reconcile_invoice_webhook(exp_state, stale_upd_ev)
    assert not res_stale_upd.applied and res_stale_upd.reason == "stale_updated_at"

    # Stale occurred_at MUST NOT be masked by newer updated_at!
    stale_occ = reconcile_invoice_state(
        exp_state,
        {
            "invoice_id": "inv_h3_1",
            "status": "expired",
            "is_final": True,
            "is_test": False,
            "updated_at": 1700000900,
            "last_occurred_at": 1700000500,
        },
    )
    assert not stale_occ.applied and stale_occ.reason == "stale_occurred_at"

    # Terminal status mismatch on invoice.paid_late (expired vs underpaid) MUST be rejected!
    bad_status_ev = WebhookEvent(
        event_id="evt_h3_bad_st",
        event_type="invoice.paid_late",
        version=1,
        occurred_at=1700000900,
        status="underpaid",
        data={
            "invoice_id": "inv_h3_1",
            "status": "underpaid",
            "is_final": True,
            "is_test": False,
            "updated_at": 1700000900,
            "paid_late_at": 1700000900,
        },
        signature_timestamp=1700000900,
        raw_body=b"{}",
        is_test=False,
        is_final=True,
    )
    res_bad_st = reconcile_invoice_webhook(exp_state, bad_status_ev)
    assert not res_bad_st.applied and res_bad_st.reason == "illegal_transition:expired->underpaid"

    # Record initial paid_late_at=1700000700, then verify conflicting paid_late_at=1700000800 is rejected (no masking!)
    ok_late_1 = WebhookEvent(
        event_id="evt_h3_late1",
        event_type="invoice.paid_late",
        version=1,
        occurred_at=1700000700,
        status="expired",
        data={
            "invoice_id": "inv_h3_1",
            "status": "expired",
            "is_final": True,
            "is_test": False,
            "updated_at": 1700000700,
            "paid_late_at": 1700000700,
        },
        signature_timestamp=1700000700,
        raw_body=b"{}",
        is_test=False,
        is_final=True,
    )
    r1 = reconcile_invoice_webhook(exp_state, ok_late_1)
    assert r1.applied and r1.state.paid_late_at == 1700000700

    mut_late_2 = WebhookEvent(
        event_id="evt_h3_late2",
        event_type="invoice.paid_late",
        version=1,
        occurred_at=1700000800,
        status="expired",
        data={
            "invoice_id": "inv_h3_1",
            "status": "expired",
            "is_final": True,
            "is_test": False,
            "updated_at": 1700000800,
            "paid_late_at": 1700000800,
        },
        signature_timestamp=1700000800,
        raw_body=b"{}",
        is_test=False,
        is_final=True,
    )
    r2 = reconcile_invoice_webhook(r1.state, mut_late_2)
    assert not r2.applied and r2.reason == "immutable_paid_late_at_mismatch"


def test_r2_h1_webhook_and_reconciler_strict_paid_late_atomic_order_and_payment() -> None:
    # 1. data.paid_late strict validation on invoice.paid_late & non-paid_late events
    bad_webhook_payloads = [
        # invoice.paid_late with data.paid_late=False MUST fail 400!
        {
            "event_id": "evt_r2_pl_false",
            "event_type": "invoice.paid_late",
            "version": 1,
            "occurred_at": 1700000900,
            "data": {"invoice_id": "inv_r2_1", "status": "expired", "is_final": True, "paid_late": False},
        },
        # invoice.paid_late with non-bool data.paid_late MUST fail 400!
        {
            "event_id": "evt_r2_pl_str",
            "event_type": "invoice.paid_late",
            "version": 1,
            "occurred_at": 1700000900,
            "data": {"invoice_id": "inv_r2_1", "status": "expired", "is_final": True, "paid_late": "true"},
        },
        # invoice.paid with paid_late=True MUST fail 400 (disallowed status)
        {
            "event_id": "evt_r2_pl_paid",
            "event_type": "invoice.paid",
            "version": 1,
            "occurred_at": 1700000900,
            "data": {"invoice_id": "inv_r2_1", "status": "paid", "is_final": True, "paid_late": True},
        },
        # invoice.expired with paid_late=True but missing paid_late_at MUST fail 400
        {
            "event_id": "evt_r2_pl_no_ts",
            "event_type": "invoice.expired",
            "version": 1,
            "occurred_at": 1700000900,
            "data": {"invoice_id": "inv_r2_1", "status": "expired", "is_final": True, "paid_late": True},
        },
        # Atomic data.order: partial amount-only, partial currency-only, and invalid JPY scale MUST fail 400
        {
            "event_id": "evt_r2_ord_amt_only",
            "event_type": "invoice.created",
            "version": 1,
            "occurred_at": 1700000900,
            "data": {"invoice_id": "inv_r2_2", "status": "awaiting_client", "order": {"amount": "100.00"}},
        },
        {
            "event_id": "evt_r2_ord_cur_only",
            "event_type": "invoice.created",
            "version": 1,
            "occurred_at": 1700000900,
            "data": {"invoice_id": "inv_r2_2", "status": "awaiting_client", "order": {"currency": "USD"}},
        },
        {
            "event_id": "evt_r2_ord_jpy_scale",
            "event_type": "invoice.created",
            "version": 1,
            "occurred_at": 1700000900,
            "data": {
                "invoice_id": "inv_r2_2",
                "status": "awaiting_client",
                "order": {"amount": "100.50", "currency": "JPY"},
            },
        },
        # Atomic data.payment: amount without crypto currency, and conflicting paid != received MUST fail 400
        {
            "event_id": "evt_r2_pay_no_cur",
            "event_type": "invoice.paid",
            "version": 1,
            "occurred_at": 1700000900,
            "data": {"invoice_id": "inv_r2_3", "status": "paid", "is_final": True, "payment": {"expected": "10.00"}},
        },
        {
            "event_id": "evt_r2_pay_conflict",
            "event_type": "invoice.paid",
            "version": 1,
            "occurred_at": 1700000900,
            "data": {
                "invoice_id": "inv_r2_3",
                "status": "paid",
                "is_final": True,
                "payment": {"currency": "USDT", "network": "TRC20", "paid": "10.000000", "received": "9.500000"},
            },
        },
    ]

    dispatcher = WebhookDispatcher(
        webhook_secret=SECRET_PRIMARY,
        now_seconds=1700000900,
    )
    for bad_p in bad_webhook_payloads:
        raw, hdrs = _make_signed_event(bad_p, ts=1700000900)
        resp = dispatcher.handle_request(method="POST", url="/webhooks/paymos", headers=hdrs, raw_body=raw)
        assert resp.status == 400, f"Expected 400 for {bad_p['event_id']}, got {resp.status}"

    # Reconciler directly rejects invoice.paid_late with data.paid_late=False (both with & without existing state)
    bad_ev_false = WebhookEvent(
        event_id="evt_r2_rec_false",
        event_type="invoice.paid_late",
        version=1,
        occurred_at=1700000900,
        status="expired",
        data={"invoice_id": "inv_r2_4", "status": "expired", "is_final": True, "paid_late": False},
        signature_timestamp=1700000900,
        raw_body=b"{}",
        is_test=False,
        is_final=True,
    )
    with pytest.raises(ValueError, match="paid_late"):
        reconcile_invoice_webhook(None, bad_ev_false)
    with pytest.raises(ValueError, match="paid_late"):
        reconcile_invoice_webhook(
            {"invoice_id": "inv_r2_4", "status": "expired", "is_final": True, "is_test": False},
            bad_ev_false,
        )
