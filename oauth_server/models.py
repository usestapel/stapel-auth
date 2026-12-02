"""The authorization server's own tables. No django-oauth-toolkit import."""
from __future__ import annotations

from django.conf import settings
from django.db import models


class RedeemedAuthorizationCode(models.Model):
    """A code that was exchanged, kept for the code's lifetime so a replay
    can revoke what its first use minted (OAuth 2.1 §4.1.3).

    django-oauth-toolkit deletes the grant row on exchange and links no token
    to it. Only the SHA-256 of the code is stored. Rows past ``expires`` are
    deleted by the next exchange.
    """

    code_checksum = models.CharField(max_length=64, unique=True)
    # The refresh-token family the exchange started; revoking it takes every
    # access and refresh token of the chain, rotated descendants included.
    token_family = models.UUIDField(null=True, blank=True)
    # The exchange's access token, for an exchange that issued no refresh token.
    access_token_checksum = models.CharField(max_length=64, blank=True, default="")
    expires = models.DateTimeField(db_index=True)

    class Meta:
        verbose_name = "redeemed authorization code"


class AuthorizationTransaction(models.Model):
    """One consent page: the validated authorization request it shows,
    bound to the user and the browser session that saw it.

    The page carries only an opaque id; the row stores its SHA-256. The POST
    loads the row, checks the binding and the expiry, and deletes it before
    acting, so an id answers once. Expired rows are deleted when the next
    page is shown, no cron.
    """

    id_checksum = models.CharField(max_length=64, unique=True)
    # Deleting the user ends the pending consent with them.
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="+")
    # SHA-256 of a random value kept in the browser's session; a page opened
    # in another session (or after sign-out) cannot be answered.
    session_binding = models.CharField(max_length=64)
    # Not a foreign key: the client is looked up again (and judged against the
    # current allowlist) when the user answers.
    client_id = models.CharField(max_length=255)
    # redirect_uri, response_type, state, code_challenge(_method), scopes,
    # resources: exactly what the page showed and what a code is issued for.
    request = models.JSONField()
    created = models.DateTimeField()
    expires = models.DateTimeField(db_index=True)

    class Meta:
        verbose_name = "authorization transaction"
