"""stapel_auth.E035 and W021: a stapel-gdpr that cannot erase contacts beside this package."""
from importlib.metadata import PackageNotFoundError
from unittest.mock import patch

import pytest
from django.contrib.auth import get_user_model
from django.test import override_settings

from stapel_auth.checks import (
    E035_GDPR_CANNOT_ERASE_CONTACTS, W021_GDPR_VERSION_UNREADABLE, check_gdpr_can_erase_contacts,
)

CORE_ERASER = "stapel_core.gdpr.identity.anonymize_identity"


def _found(installed, **gdpr):
    with patch("importlib.metadata.version", return_value=installed), override_settings(STAPEL_GDPR=gdpr):
        return check_gdpr_can_erase_contacts()


@pytest.mark.parametrize("installed", ["0.6.0", "0.7.3", "0.8", "0.8.0", "v0.8.0", "0.8.0.post1", "0.8.0+local"])
def test_an_older_gdpr_is_an_error_that_names_the_ways_out(installed):
    [issue] = _found(installed)
    assert issue.id == E035_GDPR_CANNOT_ERASE_CONTACTS and issue.is_serious()
    for way in ("stapel-gdpr>=0.8.1", CORE_ERASER, '"delete"'):
        assert way in issue.hint


@pytest.mark.parametrize("installed", ["0.8.1", "0.9.0", "0.10.1", "1.0", "1", "0.8.1rc1", "0.9.0.dev3+gabc"])
def test_a_newer_gdpr_is_silent(installed):
    assert _found(installed) == []


UNREADABLE = ["unknown", "", "main", "0+unknown", "0.0.0", "8f3c2ab", None]


@pytest.mark.parametrize("installed", UNREADABLE)
def test_a_version_that_cannot_be_read_is_a_warning(installed):
    [issue] = _found(installed)
    assert issue.id == W021_GDPR_VERSION_UNREADABLE and not issue.is_serious()
    assert _found(installed, PRIMARY_IDENTITY_ERASURE="delete") == []


@pytest.mark.parametrize("failure", [PackageNotFoundError("stapel-gdpr"), KeyError("Version"), TypeError()])
def test_metadata_that_cannot_be_read_is_a_warning(failure):
    with patch("importlib.metadata.version", side_effect=failure):
        [issue] = check_gdpr_can_erase_contacts()
    assert issue.id == W021_GDPR_VERSION_UNREADABLE


@pytest.mark.parametrize("strategy", [CORE_ERASER, "delete", "host.identity.erase"])
def test_another_strategy_is_silent(strategy):
    assert _found("0.8.0", PRIMARY_IDENTITY_ERASURE=strategy) == []


def test_silent_without_gdpr():
    with patch("django.apps.apps.is_installed", side_effect=lambda name: name != "stapel_gdpr"):
        assert _found("0.8.0") == []


@pytest.mark.django_db
def test_what_the_check_is_about():
    """A partial save keeps the contact; the eraser the hint names does not."""
    from django.utils.module_loading import import_string

    User = get_user_model()
    user = User.objects.create_user(username="holder", email="holder@example.com")
    user.email = "gone@example.invalid"
    user.save(update_fields=["email"])
    user.refresh_from_db()
    assert user.email == "holder@example.com"

    import_string(CORE_ERASER)(user)
    user.refresh_from_db()
    assert "holder" not in user.email
