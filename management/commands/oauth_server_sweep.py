"""Drain the authorization server's backlog of due work.

    python manage.py oauth_server_sweep

Ends every connection that is due (pending past the code lifetime, active
past its absolute or idle limit), deletes ended connections and activity
rows past ``RETENTION_DAYS``, delegated-mint rows past their retention and
consumed access-record ids past the accept window, step after step until
nothing is left, then writes pending revocations until none is left, the
store refuses one or two minutes have passed, and retries notifications
(``stapel_auth.oauth_server.connections.drain``). Each consent page does a
small part of this; schedule the command (every few minutes): pending
revocations of erased users and of a deployment without token exchanges or
consent pages are retried by nothing else. Idempotent; safe to run while
the server serves.
"""
from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    help = "End due OAuth connections and delete what is past its retention, until nothing is left"

    def handle(self, *args, **options):
        from django.apps import apps

        from stapel_auth.conf import auth_settings

        if not auth_settings.AUTH_OAUTH_SERVER or not (
            apps.is_installed("stapel_auth.oauth_server") and apps.is_installed("oauth2_provider")
        ):
            raise CommandError("The OAuth authorization server is not on: it needs AUTH_OAUTH_SERVER and its apps installed.")
        from stapel_auth.oauth_server.connections import drain

        done = drain()
        self.stdout.write(f"oauth_server_sweep: {done} rows ended or deleted")
