"""URLconf that mounts django-oauth-toolkit's own URLs beside the factory.

``test_stock_dot_urls_are_an_error`` points ROOT_URLCONF here: DOT's stock
views serve DOT's defaults, not the posture this package verifies.
"""
from django.urls import include, path

urlpatterns = [
    path("dot/", include("oauth2_provider.urls")),
]
