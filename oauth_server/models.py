"""The authorization server's own table. No django-oauth-toolkit import."""
from __future__ import annotations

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
