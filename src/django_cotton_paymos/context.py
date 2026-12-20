"""Pure-Python view-model builders and fail-closed presenters for all 5 Django Cotton Paymos components.

Zero Django runtime dependency: every presenter can be imported and unit-tested
directly in pure Python environments. All output strings are scrubbed through
``redactor`` and validated against canonical Paymos allowlists so templates never
need ``|safe`` or ``mark_safe``.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from typing import Any

from .catalog import (
    ASSET_DEPOSIT_NETWORKS,
    ASSET_WITHDRAWAL_NETWORKS,
    DEPOSIT_NETWORKS,
    DEPOSIT_ONLY_NETWORKS,
    ERROR_CODES_DOCS_URL,
    HTTP_STATUS_TITLES,
    MAX_UNIX_TIMESTAMP,
    NETWORK_METADATA,
    WITHDRAWAL_NETWORKS,
    asset_kind,
    build_hosted_checkout_url,
    invoice_status_category,
    is_crypto_currency,
    is_deposit_network,
    is_deposit_only_network,
    is_fiat_currency,
    is_gold_backed_asset,
    is_invoice_status,
    is_stablecoin,
    is_supported_currency,
    is_terminal_invoice_status,
    validate_checkout_url,
    validate_invoice_id,
)
from .problem import (
    MAX_DETAIL_LENGTH,
    MAX_FIELD_ERRORS,
    MAX_FIELD_MESSAGE_LENGTH,
    MAX_FIELD_NAME_LENGTH,
    FieldError,
    PaymosError,
    ProblemDetails,
    build_problem_details,
    sanitize_problem_type_uri,
)
from .reconciler import PaymosInvoiceState
from .redactor import (
    redact_and_truncate,
    redact_secrets,
    sanitize_for_display,
)

__all__ = (
    "INVOICE_STATUS_LABELS",
    "INVOICE_STATUS_TONES",
    "build_checkout_button_context",
    "build_invoice_status_context",
    "build_network_badges_context",
    "build_payment_card_context",
    "build_problem_alert_context",
    "sanitize_css_classes",
)

_SAFE_CSS_TOKEN_RE = re.compile(r"^[A-Za-z0-9_:/\[\].-]{1,64}\Z", re.ASCII)
_BUTTON_VARIANTS: frozenset[str] = frozenset({"primary", "secondary", "outline"})
_NETWORK_MODES: frozenset[str] = frozenset({"deposit", "withdrawal", "channel", "all"})
_DEPOSIT_ONLY_SET = frozenset(DEPOSIT_ONLY_NETWORKS)

INVOICE_STATUS_LABELS: Mapping[str, str] = {
    "awaiting_client": "Awaiting selection",
    "awaiting_payment": "Awaiting payment",
    "confirming": "Confirming",
    "underpaid_waiting": "Underpaid (awaiting remainder)",
    "paid": "Paid",
    "paid_over": "Overpaid",
    "underpaid": "Underpaid",
    "expired": "Expired",
    "cancelled": "Cancelled",
}

INVOICE_STATUS_TONES: Mapping[str, str] = {
    "awaiting_client": "neutral",
    "awaiting_payment": "info",
    "confirming": "info",
    "underpaid_waiting": "warning",
    "paid": "success",
    "paid_over": "success",
    "underpaid": "danger",
    "expired": "danger",
    "cancelled": "neutral",
}


def sanitize_css_classes(raw: object) -> str:
    """Restrict user-supplied CSS class strings to safe space-delimited tokens."""
    if not isinstance(raw, str) or not raw.strip():
        return ""
    safe: list[str] = []
    for tok in raw.split():
        if len(safe) >= 24:
            break
        if not _SAFE_CSS_TOKEN_RE.fullmatch(tok):
            continue
        low = tok.lower()
        if "javascript" in low or "expression" in low or "url" in low:
            continue
        if redact_secrets(tok) != tok:
            continue
        safe.append(tok)
    return " ".join(safe)


def _coerce_bool(val: object, default: bool = False) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        low = val.strip().lower()
        if low in ("true", "1", "yes", "on"):
            return True
        if low in ("false", "0", "no", "off", ""):
            return False
    return default


def _format_utc_timestamp(ts: object) -> str:
    if isinstance(ts, bool) or not isinstance(ts, int):
        return ""
    if not (1 <= ts <= MAX_UNIX_TIMESTAMP):
        return ""
    try:
        dt = datetime.fromtimestamp(ts, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return ""
    return dt.strftime("%Y-%m-%d %H:%M:%S UTC")


def _format_iso_utc_timestamp(ts: object) -> str:
    if isinstance(ts, bool) or not isinstance(ts, int):
        return ""
    if not (1 <= ts <= MAX_UNIX_TIMESTAMP):
        return ""
    try:
        dt = datetime.fromtimestamp(ts, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return ""
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _describe_asset(currency: object) -> dict[str, Any]:
    if not isinstance(currency, str) or not is_supported_currency(currency):
        return {
            "currency": "",
            "asset_kind": "unknown",
            "asset_label": "",
            "is_stablecoin": False,
            "is_gold_backed": False,
            "is_fiat": False,
        }
    kind = asset_kind(currency)
    if is_gold_backed_asset(currency):
        label = "Gold-backed asset (ERC20)"
    elif is_stablecoin(currency):
        label = "Stablecoin"
    elif is_fiat_currency(currency):
        label = "Fiat currency"
    else:
        label = ""
    return {
        "currency": currency,
        "asset_kind": kind,
        "asset_label": label,
        "is_stablecoin": is_stablecoin(currency),
        "is_gold_backed": is_gold_backed_asset(currency),
        "is_fiat": is_fiat_currency(currency),
    }


def build_checkout_button_context(
    *,
    invoice_id: object = None,
    checkout_url: object = None,
    label: object = "Pay with Paymos",
    short: object = False,
    new_tab: object = False,
    disabled: object = False,
    variant: object = "primary",
    css_class: object = "",
    secrets: Sequence[str] = (),
) -> dict[str, Any]:
    """Build a fail-closed, XSS-safe view model for ``<c-paymos.checkout-button>``.

    Strictly validates ``checkout_url`` against ``https://checkout.paymos.io/invoice/{id}``
    and ``https://pay.paymos.io/i/{id}`` bound to ``invoice_id``. Always provides
    ``rel="noopener noreferrer"`` and fails closed whenever validation fails.
    """
    clean_label = (
        redact_and_truncate(label, 120, secrets) if isinstance(label, str) and label.strip() else "Pay with Paymos"
    ) or "Pay with Paymos"
    clean_variant = variant.strip().lower() if isinstance(variant, str) else "primary"
    if clean_variant not in _BUTTON_VARIANTS:
        clean_variant = "primary"
    is_disabled = _coerce_bool(disabled, False)
    open_new_tab = _coerce_bool(new_tab, False)
    use_short = _coerce_bool(short, False)

    valid_inv_id: str | None = None
    if isinstance(invoice_id, str) and invoice_id.strip():
        try:
            valid_inv_id = validate_invoice_id(invoice_id.strip())
        except ValueError:
            valid_inv_id = None

    href = ""
    is_valid = False
    error_message = ""

    raw_url = checkout_url.strip() if isinstance(checkout_url, str) else ""
    if raw_url:
        # Fail closed if invoice_id was provided but invalid.
        if invoice_id is not None and str(invoice_id).strip() and valid_inv_id is None:
            is_valid = False
            error_message = "Checkout link unavailable."
        else:
            try:
                href = validate_checkout_url(raw_url, expected_invoice_id=valid_inv_id)
                is_valid = True
            except ValueError:
                href = ""
                is_valid = False
                error_message = "Checkout link unavailable."
    elif valid_inv_id is not None:
        href = build_hosted_checkout_url(valid_inv_id, short=use_short)
        is_valid = True
    else:
        error_message = "Checkout link unavailable."

    return {
        "is_valid": is_valid and not is_disabled,
        "href": href if (is_valid and not is_disabled) else "",
        "rel": "noopener noreferrer",
        "target": "_blank" if open_new_tab else "",
        "label": clean_label,
        "invoice_id": valid_inv_id or "",
        "variant": clean_variant,
        "disabled": is_disabled or not is_valid,
        "error_message": error_message,
        "css_class": sanitize_css_classes(css_class),
    }


def build_invoice_status_context(
    *,
    invoice: object = None,
    status: object = None,
    amount: object = None,
    currency: object = None,
    network: object = None,
    invoice_id: object = None,
    paid_late: object = False,
    is_test: object = False,
    css_class: object = "",
    secrets: Sequence[str] = (),
) -> dict[str, Any]:
    """Build a scrubbed view model for ``<c-paymos.invoice-status>`` covering all 9 canonical states."""
    eff_status = status
    eff_amount = amount
    eff_currency = currency
    eff_network = network
    eff_invoice_id = invoice_id
    eff_paid_late = _coerce_bool(paid_late, False)
    eff_is_test = _coerce_bool(is_test, False)

    if isinstance(invoice, PaymosInvoiceState):
        if not eff_status:
            eff_status = invoice.status
        if not eff_invoice_id:
            eff_invoice_id = invoice.invoice_id
        if eff_amount in (None, "") and eff_currency in (None, ""):
            if invoice.payment_expected is not None:
                eff_amount = invoice.payment_expected.amount
                eff_currency = invoice.payment_expected.currency
            elif invoice.order_money is not None:
                eff_amount = invoice.order_money.amount
                eff_currency = invoice.order_money.currency
        if not eff_network:
            eff_network = invoice.payment_network
        eff_paid_late = eff_paid_late or invoice.paid_late
        if invoice.is_test is not None:
            eff_is_test = invoice.is_test
    elif isinstance(invoice, Mapping):
        if not eff_status:
            eff_status = invoice.get("status")
        if not eff_invoice_id:
            eff_invoice_id = invoice.get("invoice_id")
        payment = invoice.get("payment")
        order = invoice.get("order")
        if eff_amount in (None, "") and eff_currency in (None, ""):
            if isinstance(payment, Mapping) and payment.get("expected") is not None and payment.get("currency"):
                eff_amount = payment.get("expected")
                eff_currency = payment.get("currency")
            elif isinstance(order, Mapping) and order.get("amount") is not None and order.get("currency"):
                eff_amount = order.get("amount")
                eff_currency = order.get("currency")
            else:
                eff_amount = invoice.get("amount")
                eff_currency = invoice.get("currency")
        if not eff_network and isinstance(payment, Mapping):
            eff_network = payment.get("network")
        if not eff_network:
            eff_network = invoice.get("network")
        raw_pl = invoice.get("paid_late")
        raw_pl_at = invoice.get("paid_late_at")
        inv_paid_late = _coerce_bool(raw_pl, False) or (
            isinstance(raw_pl_at, int) and not isinstance(raw_pl_at, bool) and raw_pl_at > 0
        ) or (
            isinstance(raw_pl_at, str)
            and bool(raw_pl_at.strip())
            and raw_pl_at.strip().lower() not in ("false", "0", "none", "null")
        )
        eff_paid_late = eff_paid_late or inv_paid_late
        if isinstance(invoice.get("is_test"), bool):
            eff_is_test = invoice["is_test"]

    raw_status = eff_status.strip() if isinstance(eff_status, str) else ""
    if is_invoice_status(raw_status):
        canon_status = raw_status
        is_known = True
        category = invoice_status_category(canon_status)
        label = INVOICE_STATUS_LABELS[canon_status]
        tone = INVOICE_STATUS_TONES[canon_status]
        is_terminal = is_terminal_invoice_status(canon_status)
    else:
        canon_status = "unknown"
        is_known = False
        category = "unknown"
        label = "Unknown status"
        tone = "neutral"
        is_terminal = False

    show_paid_late = eff_paid_late and canon_status in ("expired", "underpaid")

    clean_amount = redact_and_truncate(str(eff_amount), 64, secrets) if eff_amount not in (None, "") else ""
    raw_curr = eff_currency.strip().upper() if isinstance(eff_currency, str) else ""
    asset_info = _describe_asset(raw_curr)
    clean_currency = asset_info["currency"] or (
        redact_and_truncate(raw_curr, 24, secrets) if raw_curr else ""
    )

    raw_net = eff_network.strip().upper() if isinstance(eff_network, str) else ""
    if is_deposit_network(raw_net):
        net_meta = NETWORK_METADATA[raw_net]
        clean_network = raw_net
        network_display_name = str(net_meta["display_name"])
        network_deposit_only = is_deposit_only_network(raw_net)
    else:
        clean_network = redact_and_truncate(raw_net, 32, secrets) if raw_net else ""
        network_display_name = ""
        network_deposit_only = False

    clean_inv_id = ""
    if isinstance(eff_invoice_id, str) and eff_invoice_id.strip():
        clean_inv_id = redact_and_truncate(eff_invoice_id.strip(), 128, secrets)

    return {
        "status": canon_status,
        "is_known_status": is_known,
        "label": label,
        "category": category,
        "tone": tone,
        "is_terminal": is_terminal,
        "paid_late": show_paid_late,
        "is_test": eff_is_test,
        "amount": clean_amount,
        "currency": clean_currency,
        "asset_kind": asset_info["asset_kind"],
        "asset_label": asset_info["asset_label"],
        "is_gold_backed": asset_info["is_gold_backed"],
        "is_stablecoin": asset_info["is_stablecoin"],
        "network": clean_network,
        "network_display_name": network_display_name,
        "network_deposit_only": network_deposit_only,
        "invoice_id": clean_inv_id,
        "css_class": sanitize_css_classes(css_class),
    }


def build_payment_card_context(
    *,
    invoice: object = None,
    invoice_id: object = None,
    status: object = None,
    amount: object = None,
    currency: object = None,
    network: object = None,
    order_amount: object = None,
    order_currency: object = None,
    checkout_url: object = None,
    expires_at: object = None,
    paid_late: object = False,
    is_test: object = False,
    title: object = "Paymos Payment",
    cta_label: object = "Proceed to Checkout",
    css_class: object = "",
    secrets: Sequence[str] = (),
) -> dict[str, Any]:
    """Build a scrubbed, fail-closed view model for ``<c-paymos.payment-card>``.

    Explicitly classifies ``XAUT`` as a gold-backed asset (ERC20-only, 6 decimal places)
    and NEVER labels ``XAUT`` as a stablecoin.
    """
    eff_inv_id = invoice_id
    eff_url = checkout_url
    eff_expires = expires_at
    eff_order_amount = order_amount
    eff_order_currency = order_currency

    if isinstance(invoice, PaymosInvoiceState):
        if not eff_inv_id:
            eff_inv_id = invoice.invoice_id
        if not eff_url:
            eff_url = invoice.payment_url
        if eff_expires is None:
            eff_expires = invoice.expires_at
        if eff_order_amount in (None, "") and eff_order_currency in (None, "") and invoice.order_money is not None:
            eff_order_amount = invoice.order_money.amount
            eff_order_currency = invoice.order_money.currency
    elif isinstance(invoice, Mapping):
        if not eff_inv_id:
            eff_inv_id = invoice.get("invoice_id")
        if not eff_url:
            eff_url = invoice.get("payment_url") or invoice.get("hosted_checkout_url")
        if eff_expires is None:
            eff_expires = invoice.get("expires_at")
            if eff_expires is None and isinstance(invoice.get("payment"), Mapping):
                eff_expires = invoice["payment"].get("expires_at")
        order = invoice.get("order")
        if eff_order_amount in (None, "") and eff_order_currency in (None, "") and isinstance(order, Mapping):
            eff_order_amount = order.get("amount")
            eff_order_currency = order.get("currency")

    status_vm = build_invoice_status_context(
        invoice=invoice,
        status=status,
        amount=amount,
        currency=currency,
        network=network,
        invoice_id=eff_inv_id,
        paid_late=paid_late,
        is_test=is_test,
        secrets=secrets,
    )

    button_vm = build_checkout_button_context(
        invoice_id=eff_inv_id,
        checkout_url=eff_url,
        label=cta_label,
        disabled=status_vm["is_terminal"],
        secrets=secrets,
    )

    clean_title = (
        redact_and_truncate(title, 120, secrets) if isinstance(title, str) and title.strip() else "Paymos Payment"
    ) or "Paymos Payment"

    clean_order_amount = (
        redact_and_truncate(str(eff_order_amount), 64, secrets)
        if eff_order_amount not in (None, "")
        else ""
    )
    raw_order_curr = eff_order_currency.strip().upper() if isinstance(eff_order_currency, str) else ""
    clean_order_currency = (
        raw_order_curr
        if is_supported_currency(raw_order_curr)
        else (redact_and_truncate(raw_order_curr, 24, secrets) if raw_order_curr else "")
    )

    expires_int = eff_expires if (isinstance(eff_expires, int) and not isinstance(eff_expires, bool)) else None
    expires_display = _format_utc_timestamp(expires_int)
    expires_iso = _format_iso_utc_timestamp(expires_int)

    chain_id: int | None = None
    if status_vm["network"] in NETWORK_METADATA:
        chain_id = int(NETWORK_METADATA[status_vm["network"]]["chain_id"])

    return {
        "title": clean_title,
        "invoice_id": status_vm["invoice_id"],
        "status_vm": status_vm,
        "amount": status_vm["amount"],
        "currency": status_vm["currency"],
        "asset_kind": status_vm["asset_kind"],
        "asset_label": status_vm["asset_label"],
        "is_gold_backed": status_vm["is_gold_backed"],
        "is_stablecoin": status_vm["is_stablecoin"],
        "order_amount": clean_order_amount,
        "order_currency": clean_order_currency,
        "network": status_vm["network"],
        "network_display_name": status_vm["network_display_name"],
        "network_deposit_only": status_vm["network_deposit_only"],
        "chain_id": chain_id,
        "expires_at": expires_int,
        "expires_display": expires_display,
        "expires_iso": expires_iso,
        "is_test": status_vm["is_test"],
        "paid_late": status_vm["paid_late"],
        "show_cta": button_vm["is_valid"] and not status_vm["is_terminal"],
        "button_vm": button_vm,
        "css_class": sanitize_css_classes(css_class),
    }


def build_network_badges_context(
    *,
    mode: object = "deposit",
    currency: object = None,
    networks: object = None,
    show_chain_id: object = False,
    css_class: object = "",
) -> dict[str, Any]:
    """Build the canonical network chip list for ``<c-paymos.network-badges>``.

    - ``mode="deposit"`` / ``"all"``: 13 deposit networks (``NEAR`` & ``SUI`` marked deposit-only).
    - ``mode="withdrawal"`` / ``"channel"``: 11 withdrawal / Payment Channel networks (no ``NEAR``/``SUI``).
    - Optional ``currency`` filters strictly by ``ASSET_DEPOSIT_NETWORKS`` / ``ASSET_WITHDRAWAL_NETWORKS``.
    """
    eff_mode = mode.strip().lower() if isinstance(mode, str) else "deposit"
    if eff_mode not in _NETWORK_MODES:
        eff_mode = "deposit"
    for_withdrawal = eff_mode in ("withdrawal", "channel")
    base_list = WITHDRAWAL_NETWORKS if for_withdrawal else DEPOSIT_NETWORKS

    eff_currency = currency.strip().upper() if isinstance(currency, str) else ""
    asset_info = _describe_asset(eff_currency)
    allowed_for_currency: frozenset[str] | None = None
    if eff_currency:
        if is_crypto_currency(eff_currency):
            matrix = ASSET_WITHDRAWAL_NETWORKS if for_withdrawal else ASSET_DEPOSIT_NETWORKS
            allowed_for_currency = matrix.get(eff_currency, frozenset())
        else:
            allowed_for_currency = frozenset()

    requested_set: set[str] | None = None
    if isinstance(networks, str) and networks.strip():
        requested_set = {tok.strip().upper() for tok in networks.split(",") if tok.strip()}
    elif isinstance(networks, Sequence) and not isinstance(networks, (bytes, bytearray)):
        requested_set = {str(tok).strip().upper() for tok in networks if isinstance(tok, str) and tok.strip()}

    items: list[dict[str, Any]] = []
    for net in base_list:
        if allowed_for_currency is not None and net not in allowed_for_currency:
            continue
        if requested_set is not None and net not in requested_set:
            continue
        meta = NETWORK_METADATA[net]
        dep_only = net in _DEPOSIT_ONLY_SET
        items.append(
            {
                "code": net,
                "display_name": str(meta["display_name"]),
                "address_group": str(meta["address_group"]),
                "chain_id": int(meta["chain_id"]),
                "deposit_only": dep_only,
                "withdrawal_supported": bool(meta["withdrawal"]),
                "direction_label": "Deposit only" if dep_only else "Deposit & Withdrawal",
            }
        )

    return {
        "mode": eff_mode,
        "for_withdrawal": for_withdrawal,
        "currency": asset_info["currency"],
        "asset_kind": asset_info["asset_kind"],
        "asset_label": asset_info["asset_label"],
        "is_gold_backed": asset_info["is_gold_backed"],
        "show_chain_id": _coerce_bool(show_chain_id, False),
        "count": len(items),
        "networks": tuple(items),
        "css_class": sanitize_css_classes(css_class),
    }


def build_problem_alert_context(
    *,
    problem: object = None,
    status: object = None,
    title: object = None,
    detail: object = None,
    type_uri: object = None,
    code: object = None,
    request_id: object = None,
    retry_after: object = None,
    errors: object = None,
    css_class: object = "",
    secrets: Sequence[str] = (),
) -> dict[str, Any]:
    """Build a scrubbed, auto-escape-ready RFC 9457 view model for ``<c-paymos.problem-alert>``.

    Security invariants:
    - Validates ``type`` URI against the strict Paymos allowlist, falling back to ``"about:blank"``.
    - Scrubs secrets & control sequences from ``title``, ``detail``, ``code``, ``request_id``,
      and every field error entry.
    - Raw non-``PaymosError`` exceptions NEVER leak their message or traceback into the alert.
    """
    resolved: ProblemDetails | None = None

    if isinstance(problem, PaymosError):
        resolved = problem.problem
    elif isinstance(problem, ProblemDetails):
        resolved = problem
    elif isinstance(problem, BaseException):
        # Fail closed: NEVER expose raw Python exception message or stack trace.
        resolved = build_problem_details(
            500,
            code="internal_error",
            title="Internal Server Error",
            detail="An unexpected payment error occurred.",
            type_uri="about:blank",
            secrets=secrets,
        )
    elif isinstance(problem, Mapping):
        raw_status = problem.get("status")
        st = raw_status if (isinstance(raw_status, int) and not isinstance(raw_status, bool) and 100 <= raw_status <= 599) else 400
        raw_type = problem.get("type") if "type" in problem else problem.get("type_uri")
        safe_type = sanitize_problem_type_uri(raw_type, secrets=secrets, default_to_code_uri=False)
        raw_errs = problem.get("errors")
        err_seq = list(raw_errs) if isinstance(raw_errs, Sequence) and not isinstance(raw_errs, (str, bytes, bytearray)) else []
        resolved = build_problem_details(
            st,
            code=str(problem.get("code") or f"http_{st}"),
            title=problem.get("title") if isinstance(problem.get("title"), str) else None,
            detail=problem.get("detail") if isinstance(problem.get("detail"), str) else None,
            type_uri=safe_type,
            request_id=problem.get("request_id") if isinstance(problem.get("request_id"), str) else None,
            retry_after=problem.get("retry_after") if isinstance(problem.get("retry_after"), int) else None,
            errors=err_seq,
            secrets=secrets,
        )
    else:
        st = status if (isinstance(status, int) and not isinstance(status, bool) and 100 <= status <= 599) else 400
        safe_type = sanitize_problem_type_uri(type_uri, secrets=secrets, default_to_code_uri=False)
        err_seq = list(errors) if isinstance(errors, Sequence) and not isinstance(errors, (str, bytes, bytearray)) else []
        resolved = build_problem_details(
            st,
            code=code if isinstance(code, str) else f"http_{st}",
            title=title if isinstance(title, str) else None,
            detail=detail if isinstance(detail, str) else None,
            type_uri=safe_type,
            request_id=request_id if isinstance(request_id, str) else None,
            retry_after=retry_after if isinstance(retry_after, int) else None,
            errors=err_seq,
            secrets=secrets,
        )

    # Re-sanitize even pre-built ProblemDetails against caller-supplied secrets & strict type URI allowlist.
    safe_type_uri = sanitize_problem_type_uri(resolved.type_uri, secrets=secrets, default_to_code_uri=False)
    safe_title = (
        redact_and_truncate(resolved.title, 128, secrets)
        or HTTP_STATUS_TITLES.get(resolved.status, "Request Failed")
    )
    safe_detail = (
        redact_and_truncate(resolved.detail, MAX_DETAIL_LENGTH, secrets)
        or f"Paymos request failed with HTTP {resolved.status}."
    )
    safe_code = sanitize_for_display(resolved.code, secrets) or f"http_{resolved.status}"
    safe_req_id = sanitize_for_display(resolved.request_id, secrets) if resolved.request_id else ""

    safe_errors: list[dict[str, str]] = []
    for item in resolved.errors[:MAX_FIELD_ERRORS]:
        if isinstance(item, FieldError):
            entry: dict[str, str] = {
                "field": redact_and_truncate(item.field, MAX_FIELD_NAME_LENGTH, secrets) or "field",
                "message": redact_and_truncate(item.message, MAX_FIELD_MESSAGE_LENGTH, secrets) or "Invalid value.",
            }
            if item.code:
                clean_ec = sanitize_for_display(item.code, secrets)
                if clean_ec:
                    entry["code"] = clean_ec
            safe_errors.append(entry)

    has_docs_link = safe_type_uri.startswith(ERROR_CODES_DOCS_URL)

    return {
        "status": resolved.status,
        "title": safe_title,
        "detail": safe_detail,
        "code": safe_code,
        "type_uri": safe_type_uri,
        "has_docs_link": has_docs_link,
        "request_id": safe_req_id,
        "retry_after": resolved.retry_after,
        "category": resolved.category,
        "field_errors": tuple(safe_errors),
        "css_class": sanitize_css_classes(css_class),
    }
