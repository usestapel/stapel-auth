"""
`BEAT_SCHEDULE` (MODULE.md "Celery beat schedule"): without a host merging
this into its own `CELERY_BEAT_SCHEDULE`, the delayed (14-day) authenticator-
change strategy's day-1/7/13 notifications and the change itself never fire —
a `PENDING` request just sits there forever. This is a discoverability
contract: the schedule must name the real tasks with sane intervals,
and it must be importable from both the lazy public API and the module it's
defined in (same object, not a copy).
"""

from datetime import timedelta

from stapel_auth.tasks import (
    BEAT_SCHEDULE,
    cleanup_expired_requests,
    execute_pending_changes,
    send_change_notifications,
    sweep_expired_sessions,
)

EXPECTED_TASKS = {
    "send_change_notifications": send_change_notifications,
    "execute_pending_changes": execute_pending_changes,
    "cleanup_expired_requests": cleanup_expired_requests,
    "sweep_expired_sessions": sweep_expired_sessions,
}


def test_beat_schedule_is_reachable_from_the_public_api():
    import stapel_auth

    assert stapel_auth.BEAT_SCHEDULE is BEAT_SCHEDULE


def test_beat_schedule_names_exactly_the_expected_tasks():
    scheduled_task_names = {entry["task"] for entry in BEAT_SCHEDULE.values()}
    expected_dotted_names = {f"stapel_auth.tasks.{name}" for name in EXPECTED_TASKS}
    assert scheduled_task_names == expected_dotted_names


def test_beat_schedule_task_paths_resolve_to_the_real_shared_tasks():
    for entry in BEAT_SCHEDULE.values():
        dotted = entry["task"]
        short_name = dotted.rsplit(".", 1)[-1]
        assert short_name in EXPECTED_TASKS, f"unexpected task {dotted!r} in BEAT_SCHEDULE"
        # `@shared_task` gives every task its dotted-path name by default —
        # this is the actual contract celery beat dispatches against.
        assert EXPECTED_TASKS[short_name].name == dotted


def test_beat_schedule_intervals_are_sane():
    # Sane = positive, and ordered the way the tasks' own urgency is ordered
    # in MODULE.md: applying a due change (execute_pending_changes) can't be
    # slower than sending the notifications that precede it, and cleanup
    # (pure bookkeeping) is allowed to be the slowest of the three.
    intervals = {
        entry["task"].rsplit(".", 1)[-1]: entry["schedule"] for entry in BEAT_SCHEDULE.values()
    }
    for name, schedule in intervals.items():
        assert isinstance(schedule, timedelta), f"{name}: schedule must be a timedelta"
        assert schedule.total_seconds() > 0, f"{name}: schedule must be positive"

    assert intervals["execute_pending_changes"] <= intervals["send_change_notifications"]
    assert intervals["send_change_notifications"] <= intervals["cleanup_expired_requests"]
    # Concretely: minutes-scale for execution, hours-scale for notifications,
    # at most daily for cleanup — catches an accidental order-of-magnitude typo.
    assert timedelta(minutes=1) <= intervals["execute_pending_changes"] <= timedelta(minutes=30)
    assert timedelta(minutes=30) <= intervals["send_change_notifications"] <= timedelta(hours=6)
    assert timedelta(hours=6) <= intervals["cleanup_expired_requests"] <= timedelta(hours=24)
    # The expiry sweep bounds how long state bound to an expired session
    # lives on elsewhere: minutes, not hours.
    assert timedelta(minutes=1) <= intervals["sweep_expired_sessions"] <= timedelta(minutes=30)


def test_beat_schedule_entry_names_are_namespaced():
    # Entry keys (not task paths) are what a host's CELERY_BEAT_SCHEDULE dict
    # merges by — namespaced so merging into a host's own schedule can't
    # silently collide with an unrelated periodic task of the same short name.
    for key in BEAT_SCHEDULE:
        assert key.startswith("stapel-auth-"), key


# ── stapel_auth.W019 ─────────────────────────────────────────────────────────

CLEANUP, SWEEP = "stapel-auth-cleanup-expired-requests", "stapel-auth-sweep-expired-sessions"


def _w019(settings, schedule=None, **auth):
    from stapel_auth import checks

    settings.STAPEL_AUTH = auth
    if schedule is not None:
        settings.CELERY_BEAT_SCHEDULE = schedule
    return checks.check_required_tasks_are_scheduled()


def test_missing_clean_up_entries_are_named_and_nothing_else_is(settings):
    [found] = _w019(settings)
    assert found.id == "stapel_auth.W019"
    assert CLEANUP in found.hint and SWEEP in found.hint
    assert "execute" not in found.hint and "**" not in found.hint

    [found] = _w019(settings, {CLEANUP: BEAT_SCHEDULE[CLEANUP]})
    assert SWEEP in found.hint and CLEANUP not in found.hint


def test_entries_are_matched_by_task_name(settings):
    schedule = {"a": BEAT_SCHEDULE[CLEANUP], "b": BEAT_SCHEDULE[SWEEP]}
    assert _w019(settings, schedule) == []


def test_a_schedule_on_the_celery_app_counts(settings):
    from celery import current_app

    saved = current_app.conf.beat_schedule
    current_app.conf.beat_schedule = {"a": BEAT_SCHEDULE[CLEANUP], "b": BEAT_SCHEDULE[SWEEP]}
    try:
        assert _w019(settings) == []
    finally:
        current_app.conf.beat_schedule = saved


def test_silent_when_the_schedule_is_kept_elsewhere(settings, monkeypatch):
    from django.apps import apps

    settings.CELERY_BEAT_SCHEDULER = "django_celery_beat.schedulers:DatabaseScheduler"
    assert _w019(settings) == []
    del settings.CELERY_BEAT_SCHEDULER
    real = apps.is_installed
    monkeypatch.setattr(apps, "is_installed", lambda n: n == "django_celery_beat" or real(n))
    assert _w019(settings) == []


def test_silent_with_every_sign_in_door_closed(settings):
    from stapel_auth.urls_v1 import ANY_SIGN_IN_FLAGS

    assert _w019(settings, **{flag: False for flag in ANY_SIGN_IN_FLAGS}) == []
