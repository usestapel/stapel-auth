from django.apps import AppConfig


class OAuthServerConfig(AppConfig):
    """The authorization server's own tables: redeemed authorization codes,
    pending consent pages (``AuthorizationTransaction``), connections and
    the delegated tokens minted for them.

    Installed by hosts that turn the server on, next to ``oauth2_provider``
    (``stapel_auth.E009``). The label is explicit so it cannot collide with a
    host app called ``oauth_server``. Importing it does not import
    django-oauth-toolkit.

    ``ready`` registers the account listener that ends connections when
    their user's sessions are revoked everywhere, a refresh token of the
    approving session is reused, the account is deactivated or erased, and
    a ``pre_delete`` receiver that ends them before a user row is deleted
    (so their delegated tokens are blacklisted, not merely cascaded away),
    and, when ``OAUTH_SERVER["ACTIVITY_TOPIC"]`` is set with the axis on,
    the activity log's in-process subscriber (:mod:`.activity`).
    """

    name = "stapel_auth.oauth_server"
    label = "stapel_auth_oauth_server"
    verbose_name = "Stapel Auth — OAuth authorization server"
    default_auto_field = "django.db.models.BigAutoField"

    def ready(self):
        from django.conf import settings
        from django.db.models.signals import pre_delete

        from stapel_auth.sessions.services import register_account_listener

        from .connections import on_account_event, on_user_delete

        register_account_listener(on_account_event)
        # The activity log's in-process consumer: only with the axis on and
        # ACTIVITY_TOPIC set (inert on a broker, where consume_oauth_activity
        # reads the topic).
        from .activity import ensure_in_process_consumer

        ensure_in_process_consumer()
        pre_delete.connect(
            on_user_delete,
            sender=settings.AUTH_USER_MODEL,
            dispatch_uid="stapel_auth.oauth_server.connections.user_delete",
        )
