"""The authorization server's own tables. No django-oauth-toolkit import."""
from __future__ import annotations

import uuid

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
    # The pk of the django-oauth-toolkit application that redeemed the code:
    # only that application presenting the code again ends what it minted.
    # Not a foreign key: this table stays free of django-oauth-toolkit's
    # migrations, and a row lives 60 s.
    application_pk = models.BigIntegerField(null=True, blank=True)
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


class Connection(models.Model):
    """One consent: what a user granted one client, and the credentials that
    belong to it.

    Created ``pending`` when the user answers Allow (the request that knows
    the approving session, address and what the page showed), ``active``
    when its authorization code is exchanged, ``ended`` exactly once and only
    through :func:`stapel_auth.oauth_server.connections.end_connection`.
    Every token family, access token and delegated token minted under it
    dies with it. Lifecycle and reasons: ``connections.py``.
    """

    PENDING = "pending"
    ACTIVE = "active"
    ENDED = "ended"
    STATUSES = ((PENDING, "pending"), (ACTIVE, "active"), (ENDED, "ended"))

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    # Erasure ends the user's connections first (blacklisting what they
    # minted); a cascade from a plain user delete takes the rows with it.
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="+")
    # Not a foreign key: metadata-document application rows are purged and
    # re-registered by django-oauth-toolkit.
    client_id = models.CharField(max_length=255, db_index=True)
    # Exactly what the consent page showed: the verified host of a
    # metadata-document client (empty for a registered one), the name (the
    # operator's for a verified client, else the client's sanitised own),
    # and where the answer went.
    client_host = models.CharField(max_length=255, blank=True, default="")
    client_name = models.CharField(max_length=64, blank=True, default="")
    client_verified = models.BooleanField(default=False)
    redirect_uri = models.CharField(max_length=2048)
    redirect_host = models.CharField(max_length=255, blank=True, default="")
    resources = models.JSONField(default=list)
    scopes = models.JSONField(default=list)
    status = models.CharField(max_length=8, choices=STATUSES, default=PENDING)
    # SHA-256 of the authorization code issued with this consent; cleared at
    # activation.
    code_checksum = models.CharField(max_length=64, null=True, blank=True, unique=True)
    # django-oauth-toolkit's refresh-token family started by the exchange.
    token_family = models.UUIDField(null=True, blank=True, unique=True)
    # The exchange's access token, only for an exchange that issued no
    # refresh token.
    access_token_checksum = models.CharField(max_length=64, blank=True, default="", db_index=True)
    # The first-party session that approved (its id; no foreign key: session
    # rows are deleted) and when that session last proved a credential.
    approved_sid = models.CharField(max_length=64, blank=True, default="", db_index=True)
    approved_authenticated_at = models.DateTimeField(null=True, blank=True)
    # Shown only to the user; cleared when the connection ends.
    approved_ip = models.GenericIPAddressField(null=True, blank=True)
    approved_user_agent = models.CharField(max_length=256, blank=True, default="")
    # The language the consent page was shown in.
    language = models.CharField(max_length=16, blank=True, default="")
    consented_at = models.DateTimeField()
    activated_at = models.DateTimeField(null=True, blank=True)
    # Moves on refresh and on token exchange, never on introspection.
    last_used_at = models.DateTimeField(null=True, blank=True)
    # consented_at + CONNECTION_ABSOLUTE_SECONDS; never moved.
    absolute_expires_at = models.DateTimeField()
    ended_at = models.DateTimeField(null=True, blank=True)
    end_reason = models.CharField(max_length=24, blank=True, default="")
    # Set by the new-connection notification once it is requested.
    notified_at = models.DateTimeField(null=True, blank=True)
    # The per-user cap suppressed the notification: never requested later.
    notice_suppressed_at = models.DateTimeField(null=True, blank=True)
    # The last request of the notification, sent or not: the retry takes the
    # ones attempted longest ago first, so failing ones never starve the rest.
    notice_attempted_at = models.DateTimeField(null=True, blank=True)
    # Activity rows the per-connection cap trimmed, and the latest time one
    # of them recorded: what the activity API says is missing.
    activity_trimmed = models.PositiveIntegerField(default=0)
    activity_trimmed_last_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = "connection"
        indexes = [
            models.Index(fields=["user", "status"], name="stapel_oas_conn_user_status"),
            models.Index(fields=["status", "absolute_expires_at"], name="stapel_oas_conn_status_abs"),
            models.Index(fields=["status", "last_used_at"], name="stapel_oas_conn_status_used"),
            models.Index(fields=["status", "consented_at"], name="stapel_oas_conn_status_cons"),
            models.Index(fields=["status", "ended_at"], name="stapel_oas_conn_status_ended"),
        ]

    def __str__(self):
        return f"Connection {self.pk} ({self.status})"


class DelegatedMint(models.Model):
    """A delegated token minted by the token exchange for a connection: its
    ``jti`` is blacklisted in the shared revocation store when the
    connection ends, so a disconnect is immediate in every service.

    Rows a day past ``expires_at`` are deleted by the next exchange.
    """

    connection = models.ForeignKey(Connection, on_delete=models.CASCADE, related_name="mints")
    jti = models.CharField(max_length=64, unique=True)
    # client_id of the resource server that asked.
    resource_server = models.CharField(max_length=255)
    issued_at = models.DateTimeField()
    expires_at = models.DateTimeField(db_index=True)

    class Meta:
        verbose_name = "delegated token mint"
        indexes = [
            models.Index(fields=["connection", "expires_at"], name="stapel_oas_mint_conn_exp"),
        ]


class PendingRevocation(models.Model):
    """A delegated ``jti`` the revocation store did not take when its
    connection ended. The end itself is committed (refresh, introspection
    and the exchange refuse at once); this row is retried until the store
    takes it or the token has expired, and then deleted.

    Not tied to the user: erasure removes the connection (``SET_NULL``) and
    the entry stays until it is written or moot.
    """

    jti = models.CharField(max_length=64, unique=True)
    expires_at = models.DateTimeField(db_index=True)
    connection = models.ForeignKey(
        Connection, null=True, blank=True, on_delete=models.SET_NULL, related_name="pending_revocations"
    )
    recorded_at = models.DateTimeField()

    class Meta:
        verbose_name = "pending delegated-token revocation"


class ConnectionActivity(models.Model):
    """What a connected application read through a connection: one row per
    minute, service, route, object, workspace and outcome, with a count.

    Written only by :mod:`.activity` from stapel-core's access records,
    after the record is tied to this connection (its user, its client, a
    delegated token minted for it, a service bound to one of its resources).
    Never holds query text, titles, addresses, user agents, tokens or token
    ids. Goes with the connection (cascade); kept for ``RETENTION_DAYS``.
    The minute and the times are never later than when the record was
    consumed.
    """

    OK = "ok"
    REFUSED = "refused"
    ERROR = "error"
    # Distinct reads of a minute past ACTIVITY_MAX_NEW_ROWS_PER_MINUTE,
    # counted in one row (no service, route or object).
    OVERFLOW = "overflow"
    OUTCOMES = ((OK, "ok"), (REFUSED, "refused"), (ERROR, "error"), (OVERFLOW, "overflow"))

    # Indexed by the unique constraint, whose leading column it is.
    connection = models.ForeignKey(Connection, on_delete=models.CASCADE, related_name="activity", db_index=False)
    # The minute the first record of this row happened in (never later than
    # when it was consumed).
    bucket = models.DateTimeField()
    service = models.CharField(max_length=64)
    # The resource service's URL name (resolver view_name), never a path.
    route = models.CharField(max_length=128, blank=True, default="")
    # The first UUID path parameter that is not the workspace, else empty.
    object_id = models.CharField(max_length=36, blank=True, default="")
    # The workspace the request named, else empty.
    workspace_id = models.CharField(max_length=36, blank=True, default="")
    outcome = models.CharField(max_length=8, choices=OUTCOMES)
    count = models.PositiveIntegerField(default=1)
    first_at = models.DateTimeField()
    last_at = models.DateTimeField()

    class Meta:
        verbose_name = "connection activity"
        constraints = [
            models.UniqueConstraint(
                fields=["connection", "bucket", "service", "route", "object_id", "workspace_id", "outcome"],
                name="stapel_oas_activity_row",
            ),
        ]
        indexes = [
            models.Index(fields=["bucket"], name="stapel_oas_activity_bucket"),
        ]


class ConsumedAccessRecord(models.Model):
    """The id of an access record already counted, so a redelivery is not
    counted twice. Kept as long as a record is accepted at all
    (:data:`.activity.ACCEPT_WINDOW`), then deleted. Holds nothing but the
    id and when it was consumed."""

    event_id = models.UUIDField(unique=True)
    consumed_at = models.DateTimeField(db_index=True)

    class Meta:
        verbose_name = "consumed access record"
