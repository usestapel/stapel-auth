"""stapel-core's cookie-session Origin check for a refresh token from a cookie.

``JWTCookieAuthentication`` applies the check (``STAPEL_JWT_COOKIE_CSRF``) to
the access cookie. The refresh cookie is read in the view body, where no
authenticator sees it, so the views that act on it call this.
"""


def enforce_refresh_cookie_origin(request, token_from_body) -> None:
    """Apply core's check when the refresh token *request* acts on is the
    cookie's. A token in the body is not subject to it, nor is anything while
    ``STAPEL_JWT_COOKIE_CSRF`` is off. Raises DRF's ``PermissionDenied`` (403).
    """
    from rest_framework.exceptions import PermissionDenied
    from stapel_core.django.jwt.authentication import (
        cookie_csrf_enforced,
        enforce_cookie_csrf,
    )
    from stapel_core.django.jwt.utils import extract_jwt_from_request

    if token_from_body or not cookie_csrf_enforced():
        return
    if not extract_jwt_from_request(request)[1]:
        return
    try:
        enforce_cookie_csrf(request)
    except PermissionDenied:
        # An access token core's middleware renewed on the way in stays out of
        # the refusal, as in ``otp.views._current_account_error``.
        request._request._jwt_skip_cookie_update = True
        raise
