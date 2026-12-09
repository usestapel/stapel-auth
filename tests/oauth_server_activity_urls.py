"""URLconf for the activity-log tests: the connected-applications URLconf
plus a resource service that admits delegated tokens, as a service next to
the auth service would (its access records are what the log consumes)."""
from django.http import JsonResponse
from django.urls import path
from rest_framework import permissions
from rest_framework.views import APIView
from stapel_core.django.jwt.authentication import JWTCookieAuthentication

from stapel_auth.tests.oauth_server_connections_api_urls import urlpatterns as connections_urlpatterns


class _Document(APIView):
    authentication_classes = [JWTCookieAuthentication]
    permission_classes = [permissions.IsAuthenticated]

    def get(self, request, **kwargs):
        return JsonResponse({"ok": True})


class _Broken(_Document):
    def get(self, request, **kwargs):
        return JsonResponse({"ok": False}, status=500)


urlpatterns = [
    *connections_urlpatterns,
    path("docs/", _Document.as_view(), name="docs-list"),
    path("docs/<uuid:document_id>/", _Document.as_view(), name="docs-detail"),
    path("docs/<uuid:document_id>/broken/", _Broken.as_view(), name="docs-broken"),
    path("private/<uuid:document_id>/", _Document.as_view(), name="private-detail"),
]
