"""URLconf that forces the factory on with whatever settings are live at import.

``test_forced_mount_refuses_unbuilt_settings`` imports it fresh under a
configuration the server must refuse to mount.
"""
from stapel_auth.urls import get_oauth_server_urls

urlpatterns = [*get_oauth_server_urls(enabled=True)]
