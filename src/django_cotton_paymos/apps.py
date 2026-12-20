"""Django application configuration for ``django-cotton-paymos``."""

from __future__ import annotations

from django.apps import AppConfig


class DjangoCottonPaymosConfig(AppConfig):
    """Registers Paymos Django Cotton components (``templates/cotton/paymos/``) and template tags."""

    default_auto_field = "django.db.models.BigAutoField"
    name = "django_cotton_paymos"
    verbose_name = "Paymos for Django Cotton"
