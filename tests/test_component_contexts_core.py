"""Pure-Python tests verifying zero-dependency import and all 5 Django Cotton view-model presenters."""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import django_cotton_paymos
from django_cotton_paymos.catalog import DEPOSIT_NETWORKS, WITHDRAWAL_NETWORKS
from django_cotton_paymos.context import (
    build_checkout_button_context,
    build_invoice_status_context,
    build_network_badges_context,
    build_payment_card_context,
    build_problem_alert_context,
    sanitize_css_classes,
)
from django_cotton_paymos.problem import FieldError, build_problem_details, parse_problem_details
from django_cotton_paymos.redactor import REDACTED

_SK_TEST = "sk_" + "test_"
_PK_TEST = "pk_" + "test_"


def test_core_imports_cleanly_without_requiring_django() -> None:
    assert re.fullmatch(r"\d+\.\d+\.\d+", django_cotton_paymos.__version__)
    assert hasattr(django_cotton_paymos, "PaymosClient")
    assert hasattr(django_cotton_paymos, "WebhookDispatcher")
    # Prove in a fresh interpreter that importing django_cotton_paymos NEVER loads django, django_cotton, or apps/views.
    env = dict(os.environ)
    src_dir = str(Path(__file__).resolve().parent.parent / "src")
    if (Path(src_dir) / "django_cotton_paymos").is_dir():
        existing_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = f"{src_dir}{os.pathsep}{existing_pp}" if existing_pp else src_dir
    subprocess.check_call(
        [
            sys.executable,
            "-c",
            (
                "import sys, django_cotton_paymos; "
                "assert 'django' not in sys.modules; "
                "assert 'django_cotton' not in sys.modules; "
                "assert 'django_cotton_paymos.apps' not in sys.modules; "
                "assert 'django_cotton_paymos.views' not in sys.modules"
            ),
        ],
        env=env,
    )


def test_checkout_button_context_allowlist_and_fail_closed() -> None:
    btn_secret = _SK_TEST + "leak123"
    ok = build_checkout_button_context(
        invoice_id="inv_btn1",
        checkout_url="https://checkout.paymos.io/invoice/inv_btn1",
        label=f"Pay now {btn_secret}",
    )
    assert ok["is_valid"] is True
    assert ok["href"] == "https://checkout.paymos.io/invoice/inv_btn1"
    assert ok["rel"] == "noopener noreferrer"
    assert btn_secret not in ok["label"]
    assert REDACTED in ok["label"]

    # L1: sanitize_css_classes lowercases javascript/expression/url checks and strips secret tokens
    css_secret = _SK_TEST + "css_leak_99"
    cleaned_css = sanitize_css_classes(
        f"btn JAVASCRIPT:alert Expression:bad bg-url-x {css_secret} text-sm"
    )
    assert cleaned_css == "btn text-sm"

    ok_short = build_checkout_button_context(invoice_id="inv_btn2", short=True)
    assert ok_short["is_valid"] is True
    assert ok_short["href"] == "https://pay.paymos.io/i/inv_btn2"

    for bad_url in (
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "//evil.example/invoice/inv_btn1",
        "/\\evil.example/invoice/inv_btn1",
        "https://user:pass@checkout.paymos.io/invoice/inv_btn1",
        "https://checkout.paymos.io:8443/invoice/inv_btn1",
        "https://checkout.paymos.io/invoice/inv_other",
    ):
        res = build_checkout_button_context(invoice_id="inv_btn1", checkout_url=bad_url)
        assert res["is_valid"] is False and res["href"] == "" and res["disabled"] is True


def test_invoice_status_and_payment_card_xaut_gold_backed() -> None:
    st = build_invoice_status_context(
        status="confirming",
        amount="0.250000",
        currency="XAUT",
        network="ERC20",
        invoice_id="inv_gold1",
    )
    assert st["status"] == "confirming"
    assert st["is_gold_backed"] is True
    assert st["is_stablecoin"] is False
    assert st["asset_kind"] == "gold_backed"

    card = build_payment_card_context(
        invoice_id="inv_gold1",
        status="awaiting_payment",
        amount="0.250000",
        currency="XAUT",
        network="ERC20",
        checkout_url="https://checkout.paymos.io/invoice/inv_gold1",
        expires_at=1700000900,
    )
    assert card["is_gold_backed"] is True
    assert card["is_stablecoin"] is False
    assert "Gold-backed" in card["asset_label"]
    assert "stablecoin" not in card["asset_label"].lower()
    assert card["show_cta"] is True
    assert card["expires_display"] == "2023-11-14 22:28:20 UTC"
    assert card["expires_iso"] == "2023-11-14T22:28:20Z"

    # L4: string "false" paid_late MUST coerce to False (never bool("false") -> True)
    false_late_card = build_payment_card_context(
        invoice={"invoice_id": "inv_pl_false", "status": "expired", "paid_late": "false"},
    )
    assert false_late_card["paid_late"] is False
    true_late_card = build_payment_card_context(
        invoice={"invoice_id": "inv_pl_true", "status": "expired", "paid_late": "true"},
    )
    assert true_late_card["paid_late"] is True

    # Stablecoin check
    usdt_card = build_payment_card_context(
        invoice_id="inv_usdt1",
        status="paid",
        amount="50.00",
        currency="USDT",
        network="TRC20",
    )
    assert usdt_card["is_stablecoin"] is True
    assert usdt_card["is_gold_backed"] is False
    assert usdt_card["show_cta"] is False  # terminal invoice omits CTA


def test_network_badges_13_deposit_vs_11_withdrawal_and_near_sui_deposit_only() -> None:
    dep = build_network_badges_context(mode="deposit")
    assert dep["count"] == len(DEPOSIT_NETWORKS) == 13
    by_code = {n["code"]: n for n in dep["networks"]}
    assert by_code["NEAR"]["deposit_only"] is True
    assert by_code["SUI"]["deposit_only"] is True
    assert by_code["TRC20"]["deposit_only"] is False
    assert by_code["TRC20"]["chain_id"] == 728126428
    assert by_code["TON"]["chain_id"] == -239
    assert by_code["SOL"]["chain_id"] == -2

    wd = build_network_badges_context(mode="withdrawal")
    assert wd["count"] == len(WITHDRAWAL_NETWORKS) == 11
    wd_codes = {n["code"] for n in wd["networks"]}
    assert "NEAR" not in wd_codes and "SUI" not in wd_codes

    xaut_nets = build_network_badges_context(mode="deposit", currency="XAUT")
    assert [n["code"] for n in xaut_nets["networks"]] == ["ERC20"]


def test_problem_alert_type_allowlist_about_blank_secret_scrub_and_zero_raw_exc_leak() -> None:
    title_sec = _SK_TEST + "secret_title"
    field_sec = _PK_TEST + "fieldleak1"
    # Untrusted type URI strictly falls back to "about:blank"
    bad_uri_vm = build_problem_alert_context(
        problem={
            "status": 422,
            "type": "javascript:alert(1)",
            "title": f"Bad {title_sec}",
            "detail": "Failed for Bearer supersecrettok1234",
            "code": "invalid_amount",
            "errors": [{"field": "amount", "message": f"Leak {field_sec}"}],
        }
    )
    assert bad_uri_vm["type_uri"] == "about:blank"
    assert bad_uri_vm["has_docs_link"] is False
    assert title_sec not in bad_uri_vm["title"]
    assert "supersecrettok1234" not in bad_uri_vm["detail"]
    first_fe = next(iter(bad_uri_vm["field_errors"]))
    assert field_sec not in first_fe["message"]

    # M4: parse_problem_details MUST NOT extract #fragment code from untrusted type URI
    untrusted_parsed = parse_problem_details(
        400,
        {"type": "https://evil.com:8443/err?leak=1#evil_code", "detail": "Invalid input"},
    )
    assert untrusted_parsed.type_uri == "about:blank"
    assert untrusted_parsed.code == "http_400"

    trusted_parsed = parse_problem_details(
        400,
        {"type": "https://paymos.io/docs/errors/codes#invalid_amount", "detail": "Invalid amount"},
    )
    assert trusted_parsed.type_uri == "https://paymos.io/docs/errors/codes#invalid_amount"
    assert trusted_parsed.code == "invalid_amount"

    # Valid Paymos error docs URI enables docs link
    ok_problem = build_problem_details(
        400,
        code="invalid_amount",
        detail="Amount precision exceeded.",
        errors=[FieldError(field="amount", message="Too many decimals")],
    )
    ok_vm = build_problem_alert_context(problem=ok_problem)
    assert ok_vm["type_uri"] == "https://paymos.io/docs/errors/codes#invalid_amount"
    assert ok_vm["has_docs_link"] is True

    # Raw arbitrary Python exception NEVER leaks message or stack trace
    raw_exc_vm = build_problem_alert_context(problem=RuntimeError("postgres://admin:topsecret@db/pay"))
    assert raw_exc_vm["status"] == 500
    assert raw_exc_vm["type_uri"] == "about:blank"
    assert "topsecret" not in raw_exc_vm["detail"]
    assert "postgres" not in raw_exc_vm["detail"]
