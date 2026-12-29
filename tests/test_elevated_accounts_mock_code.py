"""On a mocked channel an account with elevated rights is spoken for by a real
code only; every other account keeps the mock code.

``accounts.has_elevated_rights`` says who is who.
"""
from unittest.mock import patch

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group, Permission
from django.test import override_settings
from django.urls import reverse
from rest_framework.test import APIClient
from stapel_core.verification import create_challenge

from stapel_auth.accounts import has_elevated_rights
from stapel_auth.models import Organization, OrgMembership, StaffRoleAssignment, TOTPDevice

User = get_user_model()

MOCK = "0000"
AUTH = {
    "AUTH_DELAYED_CONTACT_CHANGE": True,
    "AUTH_PHONE_LOGIN": True,
    "AUTH_PHONE_REGISTRATION": True,
    "AUTH_EMAIL_LOGIN": True,
    "AUTH_EMAIL_REGISTRATION": True,
    "AUTH_PASSWORD_LOGIN": True,
    "AUTH_PASSWORD_REGISTRATION": True,
    "AUTH_TOTP": True,
    "USE_MOCK_SMS_OTP": True,
    "USE_MOCK_EMAIL_OTP": True,
    "MOCK_OTP_CODE": MOCK,
    "OTP_RESEND_COOLDOWN": 0,
    "OTP_RATE_LIMIT_PER_HOUR": 0,
}
OWN = {"email": "holder@example.com", "phone": "+13125550199"}
NEW = {"email": "new@example.com", "phone": "+13125550100"}
PASSWORD = "Holder-pass-123!"

pytestmark = pytest.mark.django_db


@pytest.fixture(autouse=True)
def _config():
    with override_settings(URL_PREFIX="", STAPEL_AUTH=AUTH):
        yield


@pytest.fixture(autouse=True)
def sent():
    """``{address: code}`` of the codes that were really sent."""
    codes = {}

    def deliver(**kwargs):
        if kwargs.get("notification_type") == "otp_code":
            codes[kwargs.get("email") or kwargs.get("phone")] = kwargs["variables"]["code"]
        return True

    with patch("stapel_core.notifications.request_notification", side_effect=deliver):
        yield codes


# ── who ──────────────────────────────────────────────────────────────────────


def _permission():
    return Permission.objects.get(codename="view_user", content_type__app_label=User._meta.app_label)


def _superuser(user):
    User.objects.filter(pk=user.pk).update(is_superuser=True)


def _staff(user):
    User.objects.filter(pk=user.pk).update(is_staff=True)


def _staff_role(user):
    StaffRoleAssignment.objects.create(user=user, role_name="editor")


def _role_group(user):
    user.groups.add(Group.objects.create(name="role:editor"))


def _group_with_a_permission(user):
    group = Group.objects.create(name="moderators")
    group.permissions.add(_permission())
    user.groups.add(group)


def _own_permission(user):
    user.user_permissions.add(_permission())


def _nothing(user):
    pass


def _group_without_permissions(user):
    user.groups.add(Group.objects.create(name="chairs"))


def _organisation_admin(user):
    org = Organization.objects.create(name="Acme", slug="acme")
    OrgMembership.objects.create(user=user, org=org, role=OrgMembership.ROLE_ADMIN)


ELEVATED = [_superuser, _staff, _staff_role, _role_group, _group_with_a_permission, _own_permission]
ORDINARY = [_nothing, _group_without_permissions, _organisation_admin]


def name(value):
    return value.__name__.strip("_")


def account(grant, *, proved=True, **fields):
    user = User.objects.create_user(
        username="holder", password=PASSWORD,
        **{**OWN, "is_email_verified": proved, "is_phone_verified": proved, **fields},
    )
    grant(user)
    return User.objects.get(pk=user.pk)


def signed_in(user):
    client = APIClient()
    client.force_authenticate(user)
    return client


def post(client, route, **body):
    return client.post(reverse(route), body, format="json")


@pytest.mark.parametrize("grant", ELEVATED + ORDINARY, ids=name)
def test_who_has_elevated_rights(grant):
    assert has_elevated_rights(account(grant)) is (grant in ELEVATED)


def test_nobody_has_none():
    assert has_elevated_rights(None) is False
    assert has_elevated_rights(User(username="unsaved")) is False


# ── what ─────────────────────────────────────────────────────────────────────
# Each action answers whether *code* was enough. ``code(address)`` is asked
# after the send, so it may be the code that was sent.


def _sign_in(kind):
    def act(user, code):
        client = APIClient()
        assert post(client, f"{kind}_request", **{kind: OWN[kind]}).status_code == 200
        resp = post(client, f"{kind}_verify", **{kind: OWN[kind], "code": code(OWN[kind])})
        return resp.status_code == 200 and resp.data["user"]["id"] == str(user.pk)

    act.__name__ = f"sign_in_{kind}"
    return act


def _step_up(kind):
    def act(user, code):
        challenge = create_challenge(user, "verification.settings", [f"otp_{kind}"], 300)
        client = signed_in(user)
        body = {"factor": f"otp_{kind}"}
        at = {"challenge_id": challenge["challenge_id"]}
        sent = client.post(reverse("verification_initiate", kwargs=at), body, format="json")
        assert sent.status_code == 200, sent.content
        done = client.post(
            reverse("verification_complete", kwargs=at),
            {**body, "payload": {"code": code(OWN[kind])}, "code": code(OWN[kind])}, format="json",
        )
        return done.status_code == 200

    act.__name__ = f"step_up_{kind}"
    return act


def totp_off(user, code):
    TOTPDevice.objects.create(user=user, secret="JBSWY3DPEHPK3PXP", is_active=True)
    client = signed_in(user)
    assert post(client, "totp_disable_otp_request").status_code == 200
    resp = post(client, "totp_disable", method="otp", otp_code=code(OWN["phone"]))
    off = not TOTPDevice.objects.filter(user=user, is_active=True).exists()
    assert off is (resp.status_code == 200)
    return off


def _reset(kind):
    def act(user, code):
        client = APIClient()
        asked = post(client, f"password_reset_{kind}_request", **{kind: OWN[kind]})
        if asked.status_code == 403:
            assert asked.data["localizable_error"] == "error.403.mock_otp_admin"
            # The code of the sign-in door answers here as well.
            post(client, f"{kind}_request", **{kind: OWN[kind]})
        resp = post(
            client, f"password_reset_{kind}_verify",
            **{kind: OWN[kind], "code": code(OWN[kind]), "new_password": "Another-pass-123!"},
        )
        changed = User.objects.get(pk=user.pk).check_password("Another-pass-123!")
        assert changed is (resp.status_code == 200)
        return changed

    act.__name__ = f"reset_{kind}"
    return act


def _change(kind):
    """Both halves: *code* for the current contact, then for the new one."""
    def act(user, code):
        client = signed_in(user)
        assert post(client, f"{kind}_instant_request_old").status_code == 200
        old = post(client, f"{kind}_instant_verify_old", code=code(OWN[kind]))
        if old.status_code != 200:
            return False
        token = old.data["change_token"]
        body = {kind: NEW[kind], "change_token": token}
        assert post(client, f"{kind}_instant_request_new", **body).status_code == 200
        post(client, f"{kind}_instant_verify_new", **body, code=code(NEW[kind]))
        return getattr(User.objects.get(pk=user.pk), kind) == NEW[kind]

    act.__name__ = f"change_{kind}"
    return act


def _delayed(kind):
    def act(user, code):
        client = signed_in(user)
        body = {kind: NEW[kind]}
        assert post(client, f"{kind}_delayed_request_new", **body).status_code == 200
        done = post(client, f"{kind}_delayed_initiate", **body, code=code(NEW[kind]))
        return done.status_code in (200, 201)

    act.__name__ = f"delayed_change_{kind}"
    return act


ACTIONS = [
    act(kind) for act in (_sign_in, _step_up, _reset, _change, _delayed) for kind in OWN
] + [totp_off]


@pytest.mark.parametrize("act", ACTIONS, ids=name)
@pytest.mark.parametrize("grant", [_superuser, _group_with_a_permission, _own_permission], ids=name)
def test_the_mock_code_does_not_speak_for_an_elevated_account(act, grant):
    assert act(account(grant), lambda address: MOCK) is False


@pytest.mark.parametrize("act", ACTIONS, ids=name)
@pytest.mark.parametrize("grant", ORDINARY, ids=name)
def test_the_mock_code_works_for_an_ordinary_account_as_before(act, grant, sent):
    assert act(account(grant), lambda address: MOCK) is True
    assert sent == {}


@pytest.mark.parametrize("act", ACTIONS, ids=name)
def test_the_code_that_was_sent_works_for_an_elevated_account(act, sent):
    assert act(account(_group_with_a_permission), lambda address: sent[address]) is True


# ── a contact an elevated account has not proved ─────────────────────────────


@pytest.mark.parametrize("grant", [_superuser, _group_with_a_permission], ids=name)
@pytest.mark.parametrize("kind", list(OWN))
def test_an_unproved_contact_of_an_elevated_account_stays_with_it(grant, kind, sent):
    holder = account(grant, proved=False)
    other = User.objects.create_user(
        username="other", password=PASSWORD, email="other@example.com", phone="+13125550111",
        is_email_verified=True, is_phone_verified=True,
    )
    # Signed out, spelled otherwise, and by the change flow of another account.
    spelled = OWN[kind].upper()
    client = APIClient()
    post(client, f"{kind}_request", **{kind: spelled})
    assert post(client, f"{kind}_verify", **{kind: spelled, "code": MOCK}).status_code == 400

    client = signed_in(other)
    post(client, f"{kind}_instant_request_old")
    token = post(client, f"{kind}_instant_verify_old", code=MOCK).data["change_token"]
    body = {kind: OWN[kind], "change_token": token}
    post(client, f"{kind}_instant_request_new", **body)
    assert post(client, f"{kind}_instant_verify_new", **body, code=MOCK).status_code == 400

    assert getattr(User.objects.get(pk=holder.pk), kind) == OWN[kind]
    assert sent[OWN[kind]] != MOCK


def test_an_unproved_contact_of_an_ordinary_account_is_taken_as_before():
    holder = account(_nothing, proved=False)
    client = APIClient()
    post(client, "phone_request", phone=OWN["phone"])
    assert post(client, "phone_verify", phone=OWN["phone"], code=MOCK).status_code == 200
    assert User.objects.get(pk=holder.pk).phone is None


# ── codes issued for somebody else ───────────────────────────────────────────


@pytest.mark.parametrize("grant,taken", [(_staff, False), (_nothing, True)], ids=["staff", "ordinary"])
@pytest.mark.parametrize("kind", list(OWN))
def test_a_mock_code_asked_for_signed_out_sets_no_contact_of_an_elevated_account(kind, grant, taken):
    user = account(grant, **{kind: None, f"is_{kind}_verified": False})
    post(APIClient(), f"{kind}_request", **{kind: NEW[kind]})
    resp = post(
        signed_in(user), f"{kind}_verify", **{kind: NEW[kind], "code": MOCK, "for_current_account": True}
    )
    assert resp.status_code == (200 if taken else 400)
    assert getattr(User.objects.get(pk=user.pk), kind) == (NEW[kind] if taken else None)


def test_a_mock_code_issued_before_the_account_had_the_contact_is_wrong():
    client = APIClient()
    post(client, "email_request", email=OWN["email"])
    user = account(_superuser)
    assert post(client, "email_verify", email=OWN["email"], code=MOCK).status_code == 400
    assert User.objects.get(pk=user.pk).email == OWN["email"]


@override_settings(STAPEL_AUTH={**AUTH, "USE_MOCK_EMAIL_OTP": False, "USE_MOCK_SMS_OTP": False})
def test_without_a_mock_nobodys_rights_are_looked_up(sent):
    account(_superuser)
    with patch("stapel_auth.accounts.has_elevated_rights", side_effect=AssertionError):
        client = APIClient()
        assert post(client, "email_request", email=OWN["email"]).status_code == 200
        assert post(
            client, "email_verify", email=OWN["email"], code=sent[OWN["email"]]
        ).status_code == 200


@pytest.mark.parametrize("grant", [_own_permission, _group_with_a_permission], ids=name)
def test_a_mirroring_service_is_not_told_about_permissions(grant):
    from stapel_auth.user_projection import projection_payload

    payload = projection_payload(account(grant))
    assert (payload["is_staff"], payload["is_superuser"]) == (False, False)
    assert not {"permissions", "user_permissions", "groups", "staff_roles"} & set(payload)
