from django.apps import AppConfig


class OAuthServerConfig(AppConfig):
    """The authorization server's own tables: redeemed authorization codes
    and pending consent pages (``AuthorizationTransaction``).

    Installed by hosts that turn the server on, next to ``oauth2_provider``
    (``stapel_auth.E009``). The label is explicit so it cannot collide with a
    host app called ``oauth_server``. Importing it does not import
    django-oauth-toolkit.
    """

    name = "stapel_auth.oauth_server"
    label = "stapel_auth_oauth_server"
    verbose_name = "Stapel Auth — OAuth authorization server"
    default_auto_field = "django.db.models.BigAutoField"
