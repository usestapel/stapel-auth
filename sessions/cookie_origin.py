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


def refresh_read_refused(request) -> bool:
    """Whether a refresh request that is not a POST (GET, HEAD) is refused.

    With ``STAPEL_JWT_COOKIE_CSRF`` on and the refresh token in the cookie:

    - ``Sec-Fetch-Site`` of ``same-origin`` or ``none``: served.
    - Any other value: served with core's proof, an ``Origin`` or ``Referer``
      of this host or of ``CSRF_TRUSTED_ORIGINS``, or
      ``X-Requested-With: XMLHttpRequest``.
    - No ``Sec-Fetch-Site``: core's proof is asked for when the request has an
      ``Origin``, a ``Referer`` or an ``X-Requested-With``. A request with
      none of the four headers is served.

    A refused request leaves every token cookie as it is, also where core's
    middleware had decided to renew or remove one.
    """
    from stapel_core.django.jwt.authentication import (
        cookie_csrf_enforced,
        cookie_origin_proof_ok,
    )
    from stapel_core.django.jwt.utils import (
        extract_jwt_from_request,
        withhold_token_cookies,
    )

    if not cookie_csrf_enforced() or not extract_jwt_from_request(request)[1]:
        return False
    site = request.META.get("HTTP_SEC_FETCH_SITE")
    if site in ("same-origin", "none"):
        return False
    if site is None and not any(
        header in request.META
        for header in ("HTTP_ORIGIN", "HTTP_REFERER", "HTTP_X_REQUESTED_WITH")
    ):
        return False
    if cookie_origin_proof_ok(request):
        return False
    withhold_token_cookies(request)
    getattr(request, "_request", request)._jwt_clear_cookies = False
    return True


def logout_leaves_cookies(request, ended: bool) -> bool:
    """Whether the logout response clears no cookie.

    With ``STAPEL_JWT_COOKIE_CSRF`` on, a logout clears the browser's cookies
    only when it ended something or the browser sent a token cookie with core's
    origin proof. *ended*: the request carried a token that verifies, in the
    body, the cookie or the ``Authorization`` header.
    """
    from stapel_core.django.jwt.authentication import (
        cookie_csrf_enforced,
        cookie_origin_proof_ok,
    )
    from stapel_core.django.jwt.utils import jwt_cookie_names

    if ended or not cookie_csrf_enforced():
        return False
    has_token_cookie = any(request.COOKIES.get(name) for name in jwt_cookie_names())
    return not (has_token_cookie and cookie_origin_proof_ok(request))
