from django.apps import AppConfig


class StapelAuthConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'stapel_auth'
    label = 'authentication'   # keeps existing migration history / DB tables intact
    verbose_name = 'Stapel Auth'

    def ready(self):
        from django.conf import settings
        from django.utils.module_loading import import_string
        from stapel_core.oauth import register_provider
        from .conf import auth_settings

        classes = list(auth_settings.OAUTH_PROVIDER_CLASSES)
        if getattr(settings, 'DEBUG', False):
            classes.append('stapel_auth.oauth_providers.TestProvider')

        for cls_path in classes:
            register_provider(import_string(cls_path)())

        # Step-up verification factors: the mechanism (challenge/grant
        # stores, @requires_verification) lives in stapel-core; the concrete
        # factor implementations on top of the auth services are registered
        # here. register_factor is idempotent per factor id.
        from stapel_core.verification import register_factor
        from .verification_factors import DEFAULT_FACTOR_CLASSES
        for factor_cls in DEFAULT_FACTOR_CLASSES:
            register_factor(factor_cls())

        # One answer for "is this refresh token honoured": the middleware's
        # mint-from-refresh asks the same session table the refresh view does.
        from stapel_core.django.jwt.provider import register_refresh_check
        from .sessions.services import refresh_is_honoured
        register_refresh_check(refresh_is_honoured)
        # ...and every access token such a mint produces is recorded on the
        # refresh token's session, so revoking the session revokes it too.
        from stapel_core.django.jwt.provider import register_access_observer
        from .sessions.services import record_minted_access
        register_access_observer(record_minted_access)

        # comm Function providers (auth.verification.policy). Importing the
        # module runs the @function decorators; re-imports are no-ops and
        # re-registering the same handler object is idempotent.
        from . import functions  # noqa: F401

        # In monolith mode (no GDPR_COLLECTING_SERVICES), register the GDPR provider
        # in-process so the orchestrator can call it directly.
        # In microservices mode the bus consumer (management/commands/consume_gdpr.py) handles it.
        if not getattr(settings, 'GDPR_COLLECTING_SERVICES', None):
            from stapel_core.gdpr import gdpr_registry
            from .gdpr import AuthGDPRProvider
            gdpr_registry.register(AuthGDPRProvider())

        # The erasure protocol (stapel-gdpr 0.5.0+), implemented once in
        # stapel-core: gdpr.erasure.requested -> erase -> gdpr.section.erased
        # with a deterministic receipt inside the erase's transaction, plus
        # the gdpr.owner.probe answer from the same module. Unconditional —
        # auth was the fleet's only declared owner that answered no probe, so
        # owners-health reported `auth: alive=false` in a deployment where the
        # erasure worked fine. Liveness is answered by the subscriber that
        # erases or it is not evidence of anything.
        #
        # Auth is also the module that HOSTS stapel-gdpr, so both this
        # subscriber and the in-process provider above run in one process for
        # one account erasure. Registering both does not double-receipt: the
        # orchestrator's local receipt skips a part that is already done and
        # mark_section_erased excludes done parts (tests/test_gdpr_owner.py
        # pins exactly that).
        from stapel_core.gdpr import register_gdpr_owner
        from .erasure import OWNER, SUBJECT_TYPES, erase_subject
        register_gdpr_owner(OWNER, SUBJECT_TYPES, erase_subject)

        # The other half of the account life cycle: a stated no-op for
        # user.merged, which this module emits rather than consumes
        # (actions.py explains why, stapel_core.lifecycle.E001 requires the
        # position to be stated rather than left silent).
        from . import actions as _actions  # noqa: F401

        # Account activation observer (#92): announces the real is_active
        # True<->False transition as user.deactivated / user.reactivated,
        # whoever flipped the flag (service call, admin checkbox, shell).
        from .activation import register_activation_observer
        register_activation_observer()

        # User projection observer: announces every identity row this module
        # owns as user.created / user.updated, so a service holding a shadow
        # users table can materialise a user who never presented a token to
        # it (chat participant_ids, an assignee, a recipient). The consumer
        # half is the installable app stapel_auth.projection.
        from .user_projection import register_user_projection_observer
        register_user_projection_observer()

        # Contact projection observer: announces every write that establishes
        # or changes a deliverable address as user.contact.changed, so a
        # notification service's contact mirror stops depending on somebody
        # having remembered a per-view emit. Before it, the only producer was
        # the authenticator-change flow and every registration path — OAuth
        # first login above all — was silent, which is how transactional mail
        # came to be journalled "skipped: no email address" for accounts that
        # had one. See contact_projection.py.
        from .contact_projection import register_contact_projection_observer
        register_contact_projection_observer()

        # A token's claims do not replace what the account store holds, and a
        # released sign-in name ends when the account gets a new one. In this
        # order.
        from django.db.models.signals import pre_save

        from .accounts import forget_released_logins, keep_stored_identity
        pre_save.connect(
            keep_stored_identity,
            sender=settings.AUTH_USER_MODEL,
            dispatch_uid="stapel_auth.accounts.keep_stored_identity",
        )
        pre_save.connect(
            forget_released_logins,
            sender=settings.AUTH_USER_MODEL,
            dispatch_uid="stapel_auth.accounts.forget_released_logins",
        )

        # System check: USE_MOCK_*_OTP left on with DEBUG=False (checks.py).
        from . import checks as _checks  # noqa: F401
