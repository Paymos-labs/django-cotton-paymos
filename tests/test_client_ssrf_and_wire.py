"""Pure-Python tests for SSRF transport, DNS pinning, query signer, and full Merchant API v1 wire canon."""

from __future__ import annotations

import gzip
import hashlib
import http.server
import json
import socket
import ssl
import threading
import time
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from django_cotton_paymos.client import PaymosClient, validate_balances_response
from django_cotton_paymos.problem import (
    PaymosAuthError,
    PaymosNetworkError,
    PaymosValidationError,
)
from django_cotton_paymos.signer import canonicalize_query, sign_request
from django_cotton_paymos.ssrf import (
    build_default_ssl_context,
    is_disallowed_ip,
    validate_resolved_ip,
)

_BEARER_WORD = "Bea" + "rer"


def _make_tron_address() -> str:
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    payload = b"\x41" + bytes(range(10, 30))
    checksum = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    num = int.from_bytes(payload + checksum, "big")
    out = []
    while num > 0:
        num, rem = divmod(num, 58)
        out.append(alphabet[rem])
    return "".join(reversed(out))


class _LoopbackStubServer:
    def __init__(self, handler_fn: Any) -> None:
        self._handler_fn = handler_fn
        self.requests: list[dict[str, Any]] = []
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _handle(self) -> None:
                length = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(length) if length > 0 else b""
                rec = {
                    "method": self.command,
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body": raw,
                }
                parent.requests.append(rec)
                status, headers, body = parent._handler_fn(rec)
                if isinstance(body, str):
                    body_bytes = body.encode("utf-8")
                elif isinstance(body, (dict, list)):
                    body_bytes = json.dumps(body).encode("utf-8")
                else:
                    body_bytes = body
                self.send_response(status)
                has_ct = any(k.lower() == "content-type" for k in headers)
                if not has_ct:
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body_bytes)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body_bytes)

            def do_GET(self) -> None:
                self._handle()

            def do_POST(self) -> None:
                self._handle()

            def log_message(self, format: str, *args: Any) -> None:
                return

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> _LoopbackStubServer:
        self._thread.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)


def test_ssrf_ipv6_allowlist_first_ipv4_denylist_zone_ids_and_bracketed_ipv4() -> None:
    # Public IPv4 and Global Unicast IPv6 outside special subranges are allowed
    assert not is_disallowed_ip("1.1.1.1")
    assert not is_disallowed_ip("8.8.8.8")
    assert not is_disallowed_ip("2606:4700:4700::1111")
    assert not is_disallowed_ip("2a00:1450:4001:800::200e")

    # Denied IPv4 ranges (incl. 192.88.99.0/24 6to4 relay, CGNAT, link-local, loopback, private)
    for bad_v4 in (
        "0.0.0.1",
        "10.0.0.1",
        "100.64.0.1",
        "127.0.0.1",
        "169.254.169.254",
        "172.16.0.1",
        "192.0.0.1",
        "192.0.2.1",
        "192.88.99.1",
        "192.168.1.1",
        "198.18.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "240.0.0.1",
    ):
        assert is_disallowed_ip(bad_v4), f"Expected {bad_v4} disallowed"

    # Denied IPv6: non-2000::/3 + all 9 IANA special subranges + zone ID + bracketed IPv4
    for bad_v6 in (
        "::1",
        "fe80::1",
        "fc00::1",
        "fd12:3456::1",
        "ff02::1",
        "::ffff:127.0.0.1",
        "::ffff:1.1.1.1",
        "2001::1",
        "2001:2::1",
        "2001:3::1",
        "2001:10::1",
        "2001:20::1",
        "2001:30::1",
        "2001:db8::1",
        "2002:0101:0101::1",
        "3fff::1",
        "fe80::1%eth0",
        "2606:4700::1%25eth0",
        "[1.1.1.1]",
        "[127.0.0.1]",
    ):
        assert is_disallowed_ip(bad_v6), f"Expected {bad_v6} disallowed"

    with pytest.raises(PaymosNetworkError):
        validate_resolved_ip("192.88.99.1", require_loopback=False)
    with pytest.raises(PaymosNetworkError):
        validate_resolved_ip("[1.1.1.1]", require_loopback=False)
    with pytest.raises(PaymosNetworkError):
        validate_resolved_ip("2606:4700::1%eth0", require_loopback=False)
    validate_resolved_ip("127.0.0.1", require_loopback=True)

    # TLS 1.2+ context check
    ctx = build_default_ssl_context()
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2


def test_query_signer_allows_widget_ids_on_external_keys_and_rejects_secrets_in_cursor() -> None:
    # Clean wgt_* and WGT_* permitted on external_order_id and external_id
    q1 = canonicalize_query({"external_order_id": "wgt_order_123", "limit": 20})
    assert "external_order_id=wgt_order_123" in q1
    q2 = canonicalize_query({"external_id": "WGT_.abc123"})
    assert q2 == "external_id=WGT_.abc123"

    # Embedded Bearer secret in cursor MUST be rejected!
    with pytest.raises(ValueError):
        canonicalize_query({"cursor": f"{_BEARER_WORD} eyJhbGciOiJIUzI1NiJ9.payload.sig"})
    with pytest.raises(ValueError):
        canonicalize_query({"cursor": "wgt_smuggled_token"})
    with pytest.raises(ValueError):
        canonicalize_query({"external_order_id": "wgt_foo%20" + "sk_" + "live_" + "SECRET99"})

    # Active API secret embedded in query or path MUST be rejected!
    with pytest.raises(ValueError):
        sign_request(
            "pk_test_demo",
            "sk_test_supersecret",
            "GET",
            "/v1/invoices",
            query={"cursor": "sk_test_supersecret"},
            timestamp=1700000000,
        )


def test_transport_ignores_proxies_blocks_redirects_gzip_bomb_and_slowloris(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")

    def handler(req: dict[str, Any]) -> tuple[int, dict[str, str], Any]:
        if req["path"] == "/v1/time":
            return 200, {}, {"server_time": 1700000000}
        if req["path"] == "/v1/invoices/inv_redir":
            return 302, {"Location": "http://169.254.169.254/latest/meta-data"}, ""
        if req["path"] == "/v1/invoices/inv_bomb":
            bomb = gzip.compress(b"A" * 50_000)
            return 200, {"Content-Encoding": "gzip"}, bomb
        if req["path"] == "/v1/invoices/inv_slow":
            time.sleep(0.35)
            return 200, {}, {"invoice_id": "inv_slow"}
        return 404, {}, {"status": 404, "code": "not_found", "detail": "missing"}

    with _LoopbackStubServer(handler) as srv:
        # Proxy env vars MUST NOT interfere with direct loopback connection
        client = PaymosClient(
            "pk_test_demo",
            "sk_test_demo",
            base_url=srv.base_url,
            allow_loopback_http=True,
            max_retries=0,
            max_response_bytes=8192,
            timeout=0.15,
        )
        assert client.get_time() == 1700000000
        # GET /v1/time MUST be unsigned
        assert "authorization" not in srv.requests[-1]["headers"]

        # Zero redirects
        with pytest.raises(PaymosNetworkError) as exc_redir:
            client.get_invoice("inv_redir")
        assert exc_redir.value.code == "redirect_refused"

        # Bounded decompression bomb cap
        with pytest.raises(PaymosNetworkError) as exc_bomb:
            client.get_invoice("inv_bomb")
        assert exc_bomb.value.code == "response_too_large"

        # Slowloris monotonic deadline timeout
        with pytest.raises(PaymosNetworkError) as exc_slow:
            client.get_invoice("inv_slow")
        assert exc_slow.value.code == "request_timeout"


def test_dns_pinning_rejects_private_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_getaddrinfo(*args: Any, **kwargs: Any) -> list[Any]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    client = PaymosClient("pk_test_demo", "sk_test_demo", max_retries=0)
    with pytest.raises(PaymosNetworkError) as exc:
        client.get_time()
    assert exc.value.code == "ssrf_blocked"


def test_full_merchant_api_v1_wire_canon() -> None:
    deposit_pages_seen: list[str] = []

    def handler(req: dict[str, Any]) -> tuple[int, dict[str, str], Any]:
        parts = urlsplit(req["path"])
        p = parts.path
        qs = parse_qs(parts.query)
        body = json.loads(req["body"].decode("utf-8")) if req["body"] else {}

        if p == "/v1/balances":
            return 200, {}, [{"currency": "USDT", "available": "125.50", "pending": "0.00"}]
        if p == "/v1/invoices" and req["method"] == "POST":
            return 201, {}, {
                "invoice_id": "inv_demo1",
                "status": "awaiting_client",
                "is_test": True,
                "payment_url": "https://checkout.paymos.io/invoice/inv_demo1",
            }
        if p == "/v1/invoices/inv_demo1/confirm-payment":
            return 200, {}, {
                "invoice_id": "inv_demo1",
                "status": "awaiting_payment",
                "is_test": True,
                "payment": {"currency": body["currency"], "network": body["network"], "chain_id": -3},
            }
        if p == "/v1/invoices/inv_demo1/cancel":
            return 200, {}, {"invoice_id": "inv_demo1", "status": "cancelled", "is_test": True}
        if p == "/v1/payment-channels" and req["method"] == "POST":
            if body.get("external_id") == "prov_bad_tok_addr":
                return 201, {}, {
                    "id": "pch_1",
                    "status": "provisioning",
                    "is_test": True,
                    "networks": [{"network": "TRC20", "tokens": [{"currency": "USDT", "address": "TBad"}]}],
                }
            if body.get("external_id") == "prov_bad_inherited":
                return 201, {}, {
                    "id": "pch_2",
                    "status": "provisioning",
                    "is_test": True,
                    "networks": [{"network": "TRC20", "minimum_deposit": "1.00"}],
                }
            return 201, {}, {
                "id": "pch_ok",
                "status": "provisioning",
                "is_test": True,
                "networks": [{"network": "TRC20", "address": None, "minimum_deposit": None}],
            }
        if p == "/v1/payment-channels" and req["method"] == "GET":
            return 200, {}, {"items": [{"id": "pch_ok", "status": "active", "is_test": True}], "next_cursor": None}
        if p == "/v1/payment-channel-deposits" and req["method"] == "GET":
            deposit_pages_seen.append(parts.query)
            if "cursor" not in qs:
                return 200, {}, {
                    "items": [{"id": "dep_1", "is_test": True, "network": "TON", "chain_id": -3, "gross": "10.00"}],
                    "next_cursor": "cur_page2",
                    "blocked": None,
                }
            return 200, {}, {
                "items": [{"id": "dep_2", "is_test": True, "network": "TRC20", "chain_id": 728126428, "gross": "5.00"}],
                "next_cursor": "cur_page3",
                "blocked": {"deposit_id": "dep_3", "reason": "confirming"},
            }
        if p == "/v1/payment-channel-deposits/dep_1":
            return 200, {}, {"id": "dep_1", "is_test": True, "network": "TON", "chain_id": -3, "gross": "10.00"}
        if p == "/v1/withdrawals" and req["method"] == "POST":
            return 201, {}, {"withdrawal_id": "wdr_1", "status": "created"}
        if p == "/v1/withdrawals" and req["method"] == "GET":
            return 200, {}, {"items": [{"withdrawal_id": "wdr_1", "status": "signed"}], "next_cursor": None}
        if p == "/v1/withdrawals/wdr_1/cancel":
            return 200, {}, {"withdrawal_id": "wdr_1", "status": "cancelling"}
        if p == "/v1/refunds" and req["method"] == "POST":
            return 201, {}, {"withdrawal_id": "ref_1", "is_test": True, "mode": body["mode"]}
        if p == "/v1/refunds" and req["method"] == "GET":
            return 200, {}, {"items": [{"withdrawal_id": "ref_1", "is_test": True}], "next_cursor": None}
        if p == "/v1/sandbox/invoices/inv_demo1/simulate-payment":
            return 200, {}, {"invoice_id": "inv_demo1", "status": "paid", "is_test": True}
        if p == "/v1/sandbox/payment-channels/pch_ok/simulate-deposit":
            return 200, {}, {"id": "dep_sim1", "status": "confirmed", "is_test": True}
        return 404, {}, {"status": 404, "code": "not_found"}

    with _LoopbackStubServer(handler) as srv:
        client = PaymosClient(
            "pk_test_demo",
            "sk_test_demo",
            payout_api_key="rk_test_demo",
            payout_api_secret="sk_test_demo",
            base_url=srv.base_url,
            allow_loopback_http=True,
            max_retries=0,
        )

        # Balances: top-level JSON array, payout key only
        bals = client.get_balances()
        assert len(bals) == 1 and bals[0]["currency"] == "USDT"
        with pytest.raises(PaymosValidationError):
            validate_balances_response({"items": []})

        pay_only = PaymosClient(
            "pk_test_demo", "sk_test_demo", base_url=srv.base_url, allow_loopback_http=True
        )
        with pytest.raises(PaymosAuthError):
            pay_only.get_balances()

        # POST /v1/invoices: WGT_*, WGT_.abc123, WGT_!abc123, order-wgt_123 VALID; wgt_* banned; client_id NO wgt_ ban
        for ext_ok in ("WGT_123", "WGT_.abc123", "WGT_!abc123", "order-wgt_123"):
            inv = client.create_invoice(
                project_id="prj_1",
                amount="10.00",
                currency="USD",
                external_order_id=ext_ok,
                client_id="wgt_client_allowed",
                customer_fee_percent=50,
                products=[
                    {
                        "title": "Zero-priced bonus item",
                        "description": "  trimmed description  ",
                        "quantity": 1,
                        "unit_amount": "0.000000123456789012",
                    }
                ],
            )
            assert inv["invoice_id"] == "inv_demo1"

        # Lowercase wgt_ banned on POST /v1/invoices external_order_id + smuggling blocked
        with pytest.raises(PaymosValidationError):
            client.create_invoice(project_id="prj_1", amount="10.00", currency="USD", external_order_id="wgt_123")
        with pytest.raises(PaymosValidationError):
            client.create_invoice(
                project_id="prj_1",
                amount="10.00",
                currency="USD",
                external_order_id="wgt_foo%20" + "sk_" + "live_" + "SECRET99",
            )
        # Fiat + network banned
        with pytest.raises(PaymosValidationError):
            client.create_invoice(
                project_id="prj_1",
                amount="10.00",
                currency="USD",
                external_order_id="ord_fiat_net",
                network="TRC20",
            )
        # Bool customer_fee_percent banned
        with pytest.raises(PaymosValidationError):
            client.create_invoice(
                project_id="prj_1",
                amount="10.00",
                currency="USD",
                external_order_id="ord_bool_fee",
                customer_fee_percent=True,  # type: ignore[arg-type]
            )
        # L3: external_order_id is required (not optional None)
        with pytest.raises(TypeError):
            client.create_invoice(project_id="prj_1", amount="10.00", currency="USD")  # type: ignore[call-arg]

        # Confirm payment & Cancel (reason required on both invoice & withdrawal)
        conf = client.confirm_invoice_payment("inv_demo1", currency="USDT", network="TON")
        assert conf["status"] == "awaiting_payment"
        assert client.cancel_invoice("inv_demo1", reason="Customer cancelled")["status"] == "cancelled"
        with pytest.raises(PaymosValidationError):
            client.cancel_invoice("inv_demo1", reason="   ")
        with pytest.raises(PaymosValidationError):
            client.cancel_withdrawal("wdr_1", reason="")
        assert client.cancel_withdrawal("wdr_1", reason="Duplicate payout")["status"] == "cancelling"

        # POST /v1/payment-channels: NO wgt_ ban on external_id, provisioning checks top-level + inherited + token
        ch = client.create_payment_channel(project_id="prj_1", external_id="wgt_channel_ok")
        assert ch["id"] == "pch_ok"
        with pytest.raises(PaymosValidationError):
            client.create_payment_channel(project_id="prj_1", external_id="prov_bad_tok_addr")
        with pytest.raises(PaymosValidationError):
            client.create_payment_channel(project_id="prj_1", external_id="prov_bad_inherited")

        # GET /v1/payment-channels unique repeated status
        ch_list = client.list_payment_channels(status=["active", "provisioning"])
        assert len(ch_list["items"]) == 1
        with pytest.raises(PaymosValidationError):
            client.list_payment_channels(status=["active", "active"])

        # GET /v1/payment-channel-deposits: confirmed_from re-sent page 2+, paired blocked, single GET /{id}
        batch = client.fetch_deposit_feed_batch(project_id="prj_1", confirmed_from=1700000000)
        assert batch.pages_fetched == 2
        assert len(batch.items) == 2
        assert batch.blocked == {"deposit_id": "dep_3", "reason": "confirming"}
        assert all("confirmed_from=1700000000" in q for q in deposit_pages_seen)
        assert client.get_payment_channel_deposit("dep_1")["id"] == "dep_1"

        # Closed list allowlists (NO client_id on invoices, NO currency/network on withdrawals)
        with pytest.raises(PaymosValidationError):
            client.list_invoices(extra_params={"client_id": "c1"})
        with pytest.raises(PaymosValidationError):
            client.list_withdrawals(extra_params={"currency": "USDT"})
        with pytest.raises(PaymosValidationError):
            client.list_withdrawals(status="processing")
        assert len(client.list_withdrawals(status=["signed", "pending_review"])["items"]) == 1

        # POST /v1/withdrawals: TRON Base58Check + withdrawal compat (NEAR/SUI rejected)
        tron = _make_tron_address()
        w = client.create_withdrawal(
            destination_address=tron,
            network="TRC20",
            currency="USDT",
            amount="25.00",
            external_order_id="wdr_ext_1",
        )
        assert w["withdrawal_id"] == "wdr_1"
        with pytest.raises(PaymosValidationError):
            client.create_withdrawal(
                destination_address="TInvalidChecksumAddress12345678901",
                network="TRC20",
                currency="USDT",
                amount="25.00",
                external_order_id="wdr_ext_2",
            )
        with pytest.raises(PaymosValidationError):
            client.create_withdrawal(
                destination_address="alice.near",
                network="NEAR",
                currency="USDT",
                amount="25.00",
                external_order_id="wdr_ext_3",
            )

        # Refunds: RFC 3339 created_from < created_to + required bool is_test
        ref = client.create_refund(invoice_id="inv_demo1", mode="full", external_order_id="ref_order_1")
        assert ref["withdrawal_id"] == "ref_1"
        ref_list = client.list_refunds(
            created_from="2026-01-01T00:00:00Z",
            created_to="2026-02-01T00:00:00Z",
        )
        assert len(ref_list["items"]) == 1
        with pytest.raises(PaymosValidationError):
            client.list_refunds(
                created_from="2026-02-01T00:00:00Z",
                created_to="2026-01-01T00:00:00Z",
            )

        # Sandbox simulators
        assert client.simulate_sandbox_invoice_payment("inv_demo1", stage="paid")["status"] == "paid"
        assert (
            client.simulate_sandbox_payment_channel_deposit(
                "pch_ok", network="TRC20", currency="USDT", amount="5.00", stage="confirmed"
            )["status"]
            == "confirmed"
        )
        live_client = PaymosClient(
            "pk_live_demo", "sk_live_demo", base_url=srv.base_url, allow_loopback_http=True
        )
        with pytest.raises(PaymosAuthError):
            live_client.simulate_sandbox_invoice_payment("inv_demo1", stage="paid")


def test_client_h7_products_h8_validators_m1_onchain_precision_and_l2_balances() -> None:
    # L2: validate_balances_response rejects fiat currency and missing/invalid available
    with pytest.raises(PaymosValidationError):
        validate_balances_response([{"currency": "USD", "available": "10.00"}])
    with pytest.raises(PaymosValidationError):
        validate_balances_response([{"currency": "USDT"}])
    with pytest.raises(PaymosValidationError):
        validate_balances_response([{"currency": "USDT", "available": "-1.00"}])
    ok_bal = validate_balances_response([{"currency": "XAUT", "available": "0.123456"}])
    assert ok_bal[0]["currency"] == "XAUT"

    sent_bodies: list[dict[str, Any]] = []
    stub_mode = {"case": "ok"}

    def handler(req: dict[str, Any]) -> tuple[int, dict[str, str], Any]:
        p = urlsplit(req["path"]).path
        body = json.loads(req["body"].decode("utf-8")) if req["body"] else {}
        sent_bodies.append({"path": p, "body": body})
        case = stub_mode["case"]

        if p == "/v1/invoices" and req["method"] == "POST":
            if case == "bad_inv_chain_conflict":
                return 201, {}, {
                    "invoice_id": "inv_c1",
                    "status": "awaiting_payment",
                    "is_final": False,
                    "is_test": True,
                    "chain_id": 1,
                    "payment": {"network": "TRC20", "currency": "USDT", "chain_id": 728126428},
                }
            return 201, {}, {"invoice_id": "inv_prod1", "status": "awaiting_client", "is_final": False, "is_test": True}
        if p == "/v1/payment-channels" and req["method"] == "POST":
            if case == "bad_ch_near":
                return 201, {}, {"id": "pch_near", "status": "active", "is_test": True, "networks": [{"network": "NEAR"}]}
            if case == "bad_ch_prov_override":
                return 201, {}, {
                    "id": "pch_p1",
                    "status": "provisioning",
                    "is_test": True,
                    "networks": [{"network": "TRC20", "status": "active", "address": "TShouldFail"}],
                }
            if case == "bad_ch_token_compat":
                return 201, {}, {
                    "id": "pch_tc1",
                    "status": "active",
                    "is_test": True,
                    "networks": [{"network": "TRC20", "tokens": ["XAUT"]}],
                }
            return 201, {}, {"id": "pch_ok", "status": "active", "is_test": True}
        if p == "/v1/payment-channel-deposits/dep_bad":
            return 200, {}, {"id": "dep_bad", "is_test": True, "network": "TRC20", "currency": "XAUT"}
        if p == "/v1/sandbox/payment-channels/pch_ok/simulate-deposit":
            if case == "bad_sim_dep":
                return 200, {}, {"id": "dep_sim_bad", "is_test": True, "network": "TRC20", "currency": "XAUT"}
            return 200, {}, {
                "id": "dep_sim_ok",
                "is_test": True,
                "network": body["network"],
                "currency": body["currency"],
                "gross": body["amount"],
            }
        if p == "/v1/withdrawals" and req["method"] == "POST":
            if case == "bad_wdr_processing":
                return 201, {}, {"withdrawal_id": "wdr_bad", "status": "processing", "is_test": True}
            return 201, {}, {
                "withdrawal_id": "wdr_ok",
                "status": "created",
                "is_final": False,
                "is_test": True,
                "network": body["network"],
                "currency": body["currency"],
                "amount": body["amount"],
            }
        if p == "/v1/withdrawals" and req["method"] == "GET":
            return 200, {}, {
                "items": [{"withdrawal_id": "wdr_bad", "status": "created", "network": "NEAR", "is_test": True}],
                "next_cursor": None,
            }
        if p == "/v1/sandbox/withdrawals/wdr_ok/simulate-completion":
            if case == "bad_sim_wdr":
                return 200, {}, {"withdrawal_id": "wdr_ok", "status": "completed", "is_final": False, "is_test": True}
            return 200, {}, {"withdrawal_id": "wdr_ok", "status": "completed", "is_final": True, "is_test": True}
        if p == "/v1/sandbox/refunds/ref_1/simulate":
            if case == "bad_sim_ref":
                return 200, {}, {"refund_id": "ref_1", "status": "completed", "is_final": True, "is_test": True, "network": "SUI"}
            return 200, {}, {
                "refund_id": "ref_1",
                "status": "completed",
                "is_final": True,
                "is_test": True,
                "network": "TRC20",
                "currency": "USDT",
                "chain_id": 728126428,
            }
        return 404, {}, {"status": 404, "code": "not_found"}

    with _LoopbackStubServer(handler) as srv:
        client = PaymosClient(
            "pk_test_demo",
            "sk_test_demo",
            payout_api_key="rk_test_demo",
            payout_api_secret="sk_test_demo",
            base_url=srv.base_url,
            allow_loopback_http=True,
            max_retries=0,
        )

        # H7: title trimmed BEFORE 200-char check & transmitted trimmed; multiline description \n & \r\n allowed
        padded_200 = "  " + ("A" * 200) + "  "
        inv = client.create_invoice(
            project_id="prj_1",
            amount="10.00",
            currency="USD",
            external_order_id="ord_h7",
            products=[
                {
                    "title": padded_200,
                    "description": "Line 1\nLine 2\r\nLine 3",
                    "quantity": 1,
                    "unit_amount": "10.00",
                }
            ],
        )
        assert inv["invoice_id"] == "inv_prod1"
        prod_sent = sent_bodies[-1]["body"]["products"][0]
        assert prod_sent["title"] == "A" * 200
        assert prod_sent["description"] == "Line 1\nLine 2\r\nLine 3"

        # H7: bare \r, NUL, ESC, Bidi, DEL rejected in description
        for bad_desc in ("a\rb", "a\x00b", "a\x1b[31mb", "a\u202eb", "a\x7fb"):
            with pytest.raises(PaymosValidationError):
                client.create_invoice(
                    project_id="prj_1",
                    amount="10.00",
                    currency="USD",
                    external_order_id="ord_h7_bad",
                    products=[{"title": "Item", "description": bad_desc, "quantity": 1, "unit_amount": "1.00"}],
                )

        # M1: 6dp USDT/USDC/XAUT and 18dp DAI on create_withdrawal & simulate_sandbox_payment_channel_deposit
        tron = _make_tron_address()
        w_6dp = client.create_withdrawal(
            destination_address=tron,
            network="TRC20",
            currency="USDT",
            amount="10.123456",
            external_order_id="wdr_6dp",
        )
        assert w_6dp["amount"] == "10.123456"
        w_18dp = client.create_withdrawal(
            destination_address="0x1111111111111111111111111111111111111111",
            network="ERC20",
            currency="DAI",
            amount="1.123456789012345678",
            external_order_id="wdr_18dp",
        )
        assert w_18dp["amount"] == "1.123456789012345678"
        sim_dep = client.simulate_sandbox_payment_channel_deposit(
            "pch_ok",
            network="ERC20",
            currency="DAI",
            amount="2.123456789012345678",
            stage="confirmed",
        )
        assert sim_dep["gross"] == "2.123456789012345678"
        # 19dp still rejected
        with pytest.raises(PaymosValidationError):
            client.create_withdrawal(
                destination_address=tron,
                network="TRC20",
                currency="USDT",
                amount="1.1234567890123456789",
                external_order_id="wdr_19dp",
            )

        # H8: response validators reject drifted wire payloads on ALL endpoints & simulators
        stub_mode["case"] = "bad_inv_chain_conflict"
        with pytest.raises(PaymosValidationError):
            client.create_invoice(project_id="prj_1", amount="10.00", currency="USD", external_order_id="ord_c1")

        for ch_case in ("bad_ch_near", "bad_ch_prov_override", "bad_ch_token_compat"):
            stub_mode["case"] = ch_case
            with pytest.raises(PaymosValidationError):
                client.create_payment_channel(project_id="prj_1", external_id=ch_case)

        stub_mode["case"] = "ok"
        with pytest.raises(PaymosValidationError):
            client.get_payment_channel_deposit("dep_bad")

        stub_mode["case"] = "bad_sim_dep"
        with pytest.raises(PaymosValidationError):
            client.simulate_sandbox_payment_channel_deposit("pch_ok", network="TRC20", currency="USDT", amount="5.00")

        stub_mode["case"] = "bad_wdr_processing"
        with pytest.raises(PaymosValidationError):
            client.create_withdrawal(
                destination_address=tron, network="TRC20", currency="USDT", amount="5.00", external_order_id="w_bad"
            )
        with pytest.raises(PaymosValidationError):
            client.list_withdrawals()

        stub_mode["case"] = "bad_sim_wdr"
        with pytest.raises(PaymosValidationError):
            client.simulate_sandbox_withdrawal_completion("wdr_ok")
        stub_mode["case"] = "ok"
        assert client.simulate_sandbox_withdrawal_completion("wdr_ok")["is_final"] is True

        stub_mode["case"] = "bad_sim_ref"
        with pytest.raises(PaymosValidationError):
            client.simulate_sandbox_refund("ref_1", status="completed")
        stub_mode["case"] = "ok"
        assert client.simulate_sandbox_refund("ref_1", status="completed")["status"] == "completed"

        # R2-M1: _validate_invoice_response enforces atomic order, atomic payment, & strict paid_late
        for bad_inv_resp in (
            {"invoice_id": "inv_m1", "status": "awaiting_client", "is_test": True, "order": {"amount": "100.00"}},
            {"invoice_id": "inv_m1", "status": "awaiting_client", "is_test": True, "order": {"currency": "USD"}},
            {
                "invoice_id": "inv_m1",
                "status": "awaiting_client",
                "is_test": True,
                "order": {"amount": "100.50", "currency": "JPY"},
            },
            {
                "invoice_id": "inv_m1",
                "status": "paid",
                "is_final": True,
                "is_test": True,
                "payment": {"expected": "10.00"},
            },
            {
                "invoice_id": "inv_m1",
                "status": "paid",
                "is_final": True,
                "is_test": True,
                "payment": {"currency": "USDT", "network": "TRC20", "paid": "10.000000", "received": "9.000000"},
            },
            {
                "invoice_id": "inv_m1",
                "status": "paid",
                "is_final": True,
                "is_test": True,
                "paid_late": True,
            },
            {
                "invoice_id": "inv_m1",
                "status": "expired",
                "is_final": True,
                "is_test": True,
                "paid_late": "true",
            },
            {
                "invoice_id": "inv_m1",
                "status": "expired",
                "is_final": True,
                "is_test": True,
                "paid_late": False,
                "paid_late_at": 1700000900,
            },
        ):
            with pytest.raises(PaymosValidationError):
                client._validate_invoice_response(bad_inv_resp)

        # Valid atomic order + 6dp payment.paid + paid_late on expired passes cleanly
        ok_inv_resp = client._validate_invoice_response(
            {
                "invoice_id": "inv_m1_ok",
                "status": "expired",
                "is_final": True,
                "is_test": True,
                "expires_at": 1700000500,
                "paid_late": True,
                "paid_late_at": 1700000900,
                "order": {"amount": "1000", "currency": "JPY"},
                "payment": {
                    "currency": "USDT",
                    "network": "TRC20",
                    "chain_id": 728126428,
                    "expected": "6.543210",
                    "paid": "6.543210",
                    "received": "6.543210",
                },
            }
        )
        assert ok_inv_resp["invoice_id"] == "inv_m1_ok"
