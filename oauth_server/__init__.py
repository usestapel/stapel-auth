"""OAuth 2.1 authorization server on django-oauth-toolkit (optional).

Install with ``pip install 'stapel-auth[oauth-server]'`` and turn on with
``STAPEL_AUTH["AUTH_OAUTH_SERVER"] = True``. Without the extra, or with the
gate off, nothing here is imported by ``stapel_auth`` itself.

Modules:

- ``config`` — ``STAPEL_AUTH["OAUTH_SERVER"]`` defaults and the builder of the
  ``OAUTH2_PROVIDER`` dict. Free of django-oauth-toolkit imports, so a settings
  module can call it.
- ``validators`` — the request validator (resource allowlist, loopback-only
  ``http`` redirects, the principal policy, code replay and refresh-family
  revocation, the client_id-from-assertion rule).
- ``cimd`` — the client ID metadata document fetcher that normalises a
  document before stock DOT judges it.
- ``consent`` — the consent page: its transaction, blocks, texts, headers
  and the continue page.
- ``views`` / ``urls`` — the authorize, token, revocation and introspection
  views, the RFC 8414 metadata and the URL factory.
- ``models`` / ``apps`` — the redeemed-code and pending-consent tables of app
  ``stapel_auth_oauth_server`` (installed by hosts that turn the server on).
- ``checks`` — boot checks (``stapel_auth.E009``–``E025``, ``W016``) and the
  mount-time posture check.
"""
