"""Hardened Django webhook view for Paymos events.

Security & framing invariants:
- Exact pre-body preflight order BEFORE reading any body stream:
  ``405`` (non-POST / method override, ``Allow: POST``) ->
  ``413`` (declared ``Content-Length > max_body_bytes``) ->
  ``415`` (non-``identity`` ``Content-Encoding`` / non-UTF-8-JSON ``Content-Type``) ->
  ``400`` (URL path/query ``%ZZ`` & ``%00..%1F``/``%7F`` + header framing).
  Pure-HTTP ``WebhookDispatcher`` emits ``Connection: close`` on pre-body rejections;
  this Django WSGI view strips PEP 3333 hop-by-hop headers (such as ``Connection``)
  when converting to Django's ``HttpResponse``.
- Bounded streaming body read capped at ``<= 1 MiB`` (stopping at ``max_body_bytes + 1``).
- Constant-time dual-secret HMAC-SHA256 ``X-Webhook-Signature`` verification returning
  uniform ``403 Forbidden`` CHECKED BEFORE consulting the replay store.
- Thread-safe binary min-heap ``InMemoryWebhookReplayStore`` with ``now_seconds`` support.
- Optional ``get_invoice_state`` / ``save_invoice_state`` monotonic 9-state reconciler
  wiring suppressing fulfillment hooks whenever ``not reconcile_result.applied``.
- Throwing hooks release in-flight leases and return scrubbed RFC 9457
  ``503 Service Unavailable`` with ``Retry-After: 5``.
- All error responses use RFC 9457 ``application/problem+json; charset=utf-8`` with
  ``X-Content-Type-Options: nosniff`` and ``Cache-Control: no-store``.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Mapping
from typing import Any

from django.conf import settings
from django.core.exceptions import RequestDataTooBig
from django.http import HttpRequest, HttpResponse
from django.utils.decorators import method_decorator
from django.views import View
from django.views.decorators.csrf import csrf_exempt

from .catalog import (
    DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    PROBLEM_CONTENT_TYPE,
)
from .problem import build_problem_details
from .reconciler import PaymosInvoiceState
from .webhook import (
    InMemoryWebhookReplayStore,
    WebhookDispatchContext,
    WebhookDispatcher,
    WebhookEvent,
    WebhookHttpResponse,
)

__all__ = (
    "PaymosWebhookView",
    "make_paymos_webhook_view",
    "paymos_webhook_view",
)

logger = logging.getLogger(__name__)
_STREAM_CHUNK_BYTES = 8192

# Process-wide thread-safe default replay store shared across Django View instances.
# Multi-worker deployments (Gunicorn/uWSGI/ASGI) should pass a shared cache/DB store
# via ``replay_store=...`` or ``settings.PAYMOS_WEBHOOK_REPLAY_STORE``.
_DEFAULT_REPLAY_STORE = InMemoryWebhookReplayStore()

# PEP 3333 forbids hop-by-hop headers on WSGI responses (wsgiref raises AssertionError).
_HOP_BY_HOP_HEADERS: frozenset[str] = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)


def _to_django_response(wire: WebhookHttpResponse) -> HttpResponse:
    response = HttpResponse(
        wire.body,
        status=wire.status,
        content_type=wire.content_type,
    )
    for k, v in wire.headers.items():
        low = k.lower()
        if low == "content-type" or low in _HOP_BY_HOP_HEADERS:
            continue
        response[k] = v
    return response


def _static_problem_django_response(
    status: int,
    code: str,
    detail: str,
    *,
    extra_headers: Mapping[str, str] | None = None,
) -> HttpResponse:
    problem = build_problem_details(status, code=code, detail=detail)
    response = HttpResponse(
        problem.to_json(),
        status=problem.status,
        content_type=PROBLEM_CONTENT_TYPE,
    )
    response["X-Content-Type-Options"] = "nosniff"
    response["Cache-Control"] = "no-store"
    if extra_headers:
        for k, v in extra_headers.items():
            low = k.lower()
            if low == "content-type" or low in _HOP_BY_HOP_HEADERS:
                continue
            response[k] = v
    return response


def _extract_raw_url(request: HttpRequest) -> str:
    meta = getattr(request, "META", None)
    if isinstance(meta, Mapping):
        for key in ("RAW_URI", "REQUEST_URI"):
            raw = meta.get(key)
            if isinstance(raw, str) and raw:
                return raw
        path_info = meta.get("PATH_INFO")
        path = path_info if isinstance(path_info, str) else getattr(request, "path", "/")
        qs = meta.get("QUERY_STRING")
        if isinstance(qs, str) and qs:
            return f"{path}?{qs}"
        return path
    return getattr(request, "path", "/")


def _extract_header_pairs(request: HttpRequest) -> list[tuple[str, str]]:
    """Extract raw HTTP header pairs from Django ``HttpRequest`` without double-counting."""
    explicit_raw = getattr(request, "_paymos_raw_headers", None)
    if isinstance(explicit_raw, list):
        return [(str(k), str(v)) for k, v in explicit_raw]

    pairs: list[tuple[str, str]] = []
    meta = getattr(request, "META", None)
    if isinstance(meta, Mapping) and meta:
        ct = meta.get("CONTENT_TYPE")
        if isinstance(ct, str) and ct != "":
            pairs.append(("Content-Type", ct))
        cl = meta.get("CONTENT_LENGTH")
        if isinstance(cl, str) and cl != "":
            pairs.append(("Content-Length", cl))
        elif isinstance(cl, int) and not isinstance(cl, bool):
            pairs.append(("Content-Length", str(cl)))
        for k, v in meta.items():
            if not isinstance(k, str) or not k.startswith("HTTP_"):
                continue
            if v is None:
                continue
            hdr_name = k[5:].replace("_", "-")
            if isinstance(v, (list, tuple)):
                for item in v:
                    pairs.append((hdr_name, str(item)))
            else:
                pairs.append((hdr_name, str(v)))
        return pairs

    headers = getattr(request, "headers", None)
    if isinstance(headers, Mapping):
        for k, v in headers.items():
            if v is not None:
                pairs.append((str(k), str(v)))
    return pairs


def _read_bounded_request_body(
    request: HttpRequest,
    *,
    max_body_bytes: int,
    header_pairs: list[tuple[str, str]],
) -> tuple[bytes | None, bool]:
    """Read request body with strict ``<= max_body_bytes`` streaming bound.

    Returns ``(body_bytes, too_large)``. Never lets an oversized body buffer past
    ``max_body_bytes + 1`` bytes when a streaming ``wsgi.input`` / ``request.read`` is present.
    """
    cached = getattr(request, "_body", None)
    if isinstance(cached, (bytes, bytearray, memoryview)):
        raw = bytes(cached)
        if len(raw) > max_body_bytes:
            return None, True
        return raw, False

    has_te = any(k.lower() == "transfer-encoding" for k, _ in header_pairs)
    has_cl = any(k.lower() == "content-length" for k, _ in header_pairs)

    meta = getattr(request, "META", None)
    wsgi_input = meta.get("wsgi.input") if isinstance(meta, Mapping) else None
    stream: Any = wsgi_input if (has_te and not has_cl and wsgi_input is not None) else request

    read_fn = getattr(stream, "read", None)
    if not callable(read_fn):
        try:
            body = request.body
        except RequestDataTooBig:
            return None, True
        raw = bytes(body)
        if len(raw) > max_body_bytes:
            return None, True
        return raw, False

    chunks: list[bytes] = []
    total = 0
    limit = max_body_bytes + 1
    try:
        while total < limit:
            to_read = min(_STREAM_CHUNK_BYTES, limit - total)
            chunk = read_fn(to_read)
            if not chunk:
                break
            if isinstance(chunk, str):
                chunk_bytes = chunk.encode("utf-8", errors="strict")
            else:
                chunk_bytes = bytes(chunk)
            total += len(chunk_bytes)
            if total > max_body_bytes:
                return None, True
            chunks.append(chunk_bytes)
    except RequestDataTooBig:
        return None, True
    except UnicodeEncodeError:
        return None, False

    return b"".join(chunks), False


def _setting_lookup(key: str, dict_key: str, default: Any = None) -> Any:
    direct = getattr(settings, key, None)
    if direct is not None:
        return direct
    cfg = getattr(settings, "PAYMOS", None)
    if isinstance(cfg, Mapping) and dict_key in cfg and cfg[dict_key] is not None:
        return cfg[dict_key]
    return default


@method_decorator(csrf_exempt, name="dispatch")
class PaymosWebhookView(View):
    """Fail-closed Django CBV for signed Paymos Merchant API v1 webhooks."""

    webhook_secret: str | None = None
    previous_webhook_secret: str | None = None
    environment: str | None = None
    tolerance_seconds: int | None = None
    max_body_bytes: int | None = None
    replay_store: Any | None = None
    now_seconds: int | Callable[[], int] | None = None
    get_invoice_state: Callable[[str, bool | None], PaymosInvoiceState | Mapping[str, Any] | None] | None = None
    save_invoice_state: Callable[[PaymosInvoiceState, WebhookEvent, WebhookDispatchContext], None] | None = None
    on_verified_event: Callable[[WebhookEvent, WebhookDispatchContext], None] | None = None
    on_invoice_event: Callable[[WebhookEvent, PaymosInvoiceState, WebhookDispatchContext], None] | None = None
    on_invoice_paid: Callable[[WebhookEvent, PaymosInvoiceState, WebhookDispatchContext], None] | None = None
    on_invoice_paid_over: Callable[[WebhookEvent, PaymosInvoiceState, WebhookDispatchContext], None] | None = None
    on_invoice_settled: Callable[[WebhookEvent, PaymosInvoiceState, WebhookDispatchContext], None] | None = None
    on_invoice_paid_late: Callable[[WebhookEvent, PaymosInvoiceState, WebhookDispatchContext], None] | None = None
    on_invoice_expired: Callable[[WebhookEvent, PaymosInvoiceState, WebhookDispatchContext], None] | None = None
    on_invoice_cancelled: Callable[[WebhookEvent, PaymosInvoiceState, WebhookDispatchContext], None] | None = None
    on_invoice_underpaid: Callable[[WebhookEvent, PaymosInvoiceState, WebhookDispatchContext], None] | None = None
    on_payment_channel_deposit: Callable[[WebhookEvent, WebhookDispatchContext], None] | None = None
    on_withdrawal_event: Callable[[WebhookEvent, WebhookDispatchContext], None] | None = None

    def _build_dispatcher(self) -> WebhookDispatcher | None:
        secret = (
            self.webhook_secret
            if self.webhook_secret is not None
            else _setting_lookup("PAYMOS_WEBHOOK_SECRET", "WEBHOOK_SECRET", "")
        )
        prev_secret = (
            self.previous_webhook_secret
            if self.previous_webhook_secret is not None
            else _setting_lookup("PAYMOS_WEBHOOK_PREVIOUS_SECRET", "WEBHOOK_PREVIOUS_SECRET", None)
        )
        env = (
            self.environment
            if self.environment is not None
            else _setting_lookup("PAYMOS_WEBHOOK_ENVIRONMENT", "WEBHOOK_ENVIRONMENT", None)
        )
        tol = (
            self.tolerance_seconds
            if self.tolerance_seconds is not None
            else _setting_lookup(
                "PAYMOS_WEBHOOK_TOLERANCE_SECONDS",
                "WEBHOOK_TOLERANCE_SECONDS",
                DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
            )
        )
        max_bytes = (
            self.max_body_bytes
            if self.max_body_bytes is not None
            else _setting_lookup(
                "PAYMOS_WEBHOOK_MAX_BODY_BYTES",
                "WEBHOOK_MAX_BODY_BYTES",
                DEFAULT_MAX_WEBHOOK_BODY_BYTES,
            )
        )
        store = (
            self.replay_store
            if self.replay_store is not None
            else _setting_lookup(
                "PAYMOS_WEBHOOK_REPLAY_STORE",
                "WEBHOOK_REPLAY_STORE",
                _DEFAULT_REPLAY_STORE,
            )
        )
        try:
            return WebhookDispatcher(
                webhook_secret=secret if isinstance(secret, str) else "",
                previous_webhook_secret=prev_secret if isinstance(prev_secret, str) else None,
                environment=env,
                tolerance_seconds=tol,
                max_body_bytes=max_bytes,
                replay_store=store,
                now_seconds=self.now_seconds,
                get_invoice_state=self.get_invoice_state,
                save_invoice_state=self.save_invoice_state,
                on_verified_event=self.on_verified_event,
                on_invoice_event=self.on_invoice_event,
                on_invoice_paid=self.on_invoice_paid,
                on_invoice_paid_over=self.on_invoice_paid_over,
                on_invoice_settled=self.on_invoice_settled,
                on_invoice_paid_late=self.on_invoice_paid_late,
                on_invoice_expired=self.on_invoice_expired,
                on_invoice_cancelled=self.on_invoice_cancelled,
                on_invoice_underpaid=self.on_invoice_underpaid,
                on_payment_channel_deposit=self.on_payment_channel_deposit,
                on_withdrawal_event=self.on_withdrawal_event,
            )
        except ValueError:
            logger.error("PaymosWebhookView configuration is invalid")
            return None

    def dispatch(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        dispatcher = self._build_dispatcher()
        if dispatcher is None:
            return _static_problem_django_response(
                403,
                "invalid_signature",
                "Webhook signature verification failed.",
            )

        method = getattr(request, "method", "") or ""
        raw_url = _extract_raw_url(request)
        header_pairs = _extract_header_pairs(request)
        instance = getattr(request, "path", None)

        # Strict pre-body preflight: 405 -> 413 -> 415 -> 400 (with Connection: close) BEFORE body read!
        preflight = dispatcher.preflight(
            method=method,
            url=raw_url,
            headers=header_pairs,
            instance=instance,
        )
        if preflight is not None:
            return _to_django_response(preflight)

        raw_bytes, too_large = _read_bounded_request_body(
            request,
            max_body_bytes=dispatcher.max_body_bytes,
            header_pairs=header_pairs,
        )
        if too_large:
            return _static_problem_django_response(
                413,
                "payload_too_large",
                f"Webhook payload exceeds maximum allowed size ({dispatcher.max_body_bytes} bytes).",
            )
        if raw_bytes is None:
            return _static_problem_django_response(
                400,
                "invalid_body",
                "Webhook request body must be raw bytes.",
            )

        wire = dispatcher.handle_request(
            method=method,
            headers=header_pairs,
            raw_body=raw_bytes,
            url=raw_url,
            instance=instance,
            skip_preflight=True,
        )
        return _to_django_response(wire)


def make_paymos_webhook_view(
    *,
    webhook_secret: str,
    previous_webhook_secret: str | None = None,
    environment: str | None = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    replay_store: Any | None = None,
    now_seconds: int | Callable[[], int] | None = None,
    get_invoice_state: Callable[[str, bool | None], PaymosInvoiceState | Mapping[str, Any] | None] | None = None,
    save_invoice_state: Callable[[PaymosInvoiceState, WebhookEvent, WebhookDispatchContext], None] | None = None,
    on_verified_event: Callable[[WebhookEvent, WebhookDispatchContext], None] | None = None,
    on_invoice_event: Callable[[WebhookEvent, PaymosInvoiceState, WebhookDispatchContext], None] | None = None,
    on_invoice_paid: Callable[[WebhookEvent, PaymosInvoiceState, WebhookDispatchContext], None] | None = None,
    on_invoice_paid_over: Callable[[WebhookEvent, PaymosInvoiceState, WebhookDispatchContext], None] | None = None,
    on_invoice_settled: Callable[[WebhookEvent, PaymosInvoiceState, WebhookDispatchContext], None] | None = None,
    on_invoice_paid_late: Callable[[WebhookEvent, PaymosInvoiceState, WebhookDispatchContext], None] | None = None,
    on_invoice_expired: Callable[[WebhookEvent, PaymosInvoiceState, WebhookDispatchContext], None] | None = None,
    on_invoice_cancelled: Callable[[WebhookEvent, PaymosInvoiceState, WebhookDispatchContext], None] | None = None,
    on_invoice_underpaid: Callable[[WebhookEvent, PaymosInvoiceState, WebhookDispatchContext], None] | None = None,
    on_payment_channel_deposit: Callable[[WebhookEvent, WebhookDispatchContext], None] | None = None,
    on_withdrawal_event: Callable[[WebhookEvent, WebhookDispatchContext], None] | None = None,
) -> Callable[..., HttpResponse]:
    """Create a configured, CSRF-exempt Django webhook view callable."""
    store = replay_store if replay_store is not None else InMemoryWebhookReplayStore()
    return csrf_exempt(
        PaymosWebhookView.as_view(
            webhook_secret=webhook_secret,
            previous_webhook_secret=previous_webhook_secret,
            environment=environment,
            tolerance_seconds=tolerance_seconds,
            max_body_bytes=max_body_bytes,
            replay_store=store,
            now_seconds=now_seconds,
            get_invoice_state=get_invoice_state,
            save_invoice_state=save_invoice_state,
            on_verified_event=on_verified_event,
            on_invoice_event=on_invoice_event,
            on_invoice_paid=on_invoice_paid,
            on_invoice_paid_over=on_invoice_paid_over,
            on_invoice_settled=on_invoice_settled,
            on_invoice_paid_late=on_invoice_paid_late,
            on_invoice_expired=on_invoice_expired,
            on_invoice_cancelled=on_invoice_cancelled,
            on_invoice_underpaid=on_invoice_underpaid,
            on_payment_channel_deposit=on_payment_channel_deposit,
            on_withdrawal_event=on_withdrawal_event,
        )
    )


paymos_webhook_view = csrf_exempt(PaymosWebhookView.as_view())
