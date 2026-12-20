"""Django template tag helpers backing ``templates/cotton/paymos/*.html``.

Security invariant:
- ZERO ``mark_safe`` / ZERO ``|safe`` output on untrusted data. Every value returned by
  these tags is a plain Python dictionary of pre-redacted, allowlist-validated strings
  rendered strictly through Django's HTML auto-escaping engine.
"""

from __future__ import annotations

from typing import Any

from django import template

from ..context import (
    build_checkout_button_context,
    build_invoice_status_context,
    build_network_badges_context,
    build_payment_card_context,
    build_problem_alert_context,
)

register = template.Library()


@register.simple_tag
def paymos_checkout_button_vm(
    invoice_id: object = None,
    checkout_url: object = None,
    label: object = "Pay with Paymos",
    short: object = False,
    new_tab: object = False,
    disabled: object = False,
    variant: object = "primary",
    css_class: object = "",
) -> dict[str, Any]:
    return build_checkout_button_context(
        invoice_id=invoice_id,
        checkout_url=checkout_url,
        label=label,
        short=short,
        new_tab=new_tab,
        disabled=disabled,
        variant=variant,
        css_class=css_class,
    )


@register.simple_tag
def paymos_invoice_status_vm(
    invoice: object = None,
    status: object = None,
    amount: object = None,
    currency: object = None,
    network: object = None,
    invoice_id: object = None,
    paid_late: object = False,
    is_test: object = False,
    css_class: object = "",
) -> dict[str, Any]:
    return build_invoice_status_context(
        invoice=invoice,
        status=status,
        amount=amount,
        currency=currency,
        network=network,
        invoice_id=invoice_id,
        paid_late=paid_late,
        is_test=is_test,
        css_class=css_class,
    )


@register.simple_tag
def paymos_payment_card_vm(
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
) -> dict[str, Any]:
    return build_payment_card_context(
        invoice=invoice,
        invoice_id=invoice_id,
        status=status,
        amount=amount,
        currency=currency,
        network=network,
        order_amount=order_amount,
        order_currency=order_currency,
        checkout_url=checkout_url,
        expires_at=expires_at,
        paid_late=paid_late,
        is_test=is_test,
        title=title,
        cta_label=cta_label,
        css_class=css_class,
    )


@register.simple_tag
def paymos_network_badges_vm(
    mode: object = "deposit",
    currency: object = None,
    networks: object = None,
    show_chain_id: object = False,
    css_class: object = "",
) -> dict[str, Any]:
    return build_network_badges_context(
        mode=mode,
        currency=currency,
        networks=networks,
        show_chain_id=show_chain_id,
        css_class=css_class,
    )


@register.simple_tag
def paymos_problem_alert_vm(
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
) -> dict[str, Any]:
    return build_problem_alert_context(
        problem=problem,
        status=status,
        title=title,
        detail=detail,
        type_uri=type_uri,
        code=code,
        request_id=request_id,
        retry_after=retry_after,
        errors=errors,
        css_class=css_class,
    )
