"""The issuer's entry to ``reconcile_user_activation``.

The command lives in ``stapel_auth.projection``, the app the services that
hold copies install; the issuer installs ``stapel_auth`` alone, and Django
finds commands by installed app.
"""
from stapel_auth.projection.management.commands.reconcile_user_activation import Command

__all__ = ["Command"]
