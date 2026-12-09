"""Consume stapel-core's access records into the authorization server's
activity log (``stapel_auth.oauth_server.activity``), on a broker bus.

    python manage.py consume_oauth_activity

Refuses to start unless ``AUTH_OAUTH_SERVER`` is on, the server's apps are
installed and ``OAUTH_SERVER["ACTIVITY_TOPIC"]`` is set. On an in-process
bus no consumer process can run; ``apps.ready`` subscribes the same function
in-process instead. Every 1000 records, or ten minutes after it last did,
it also deletes consumed record ids past the accept window and activity rows
past ``RETENTION_DAYS`` (``activity.forget_if_due``), batch after batch until
none is left; it waits for a connection lock (the in-process subscriber does
not).
"""
from django.core.management.base import CommandError

from stapel_core.bus import BaseBusConsumerCommand, Event


class Command(BaseBusConsumerCommand):
    help = "Consume delegated access records into the OAuth activity log"

    consumer_group = "auth-oauth-activity"

    def get_topics(self) -> list[str]:
        from stapel_auth.oauth_server.activity import activity_topic

        topic = activity_topic()
        if topic is None:
            raise CommandError(
                "The OAuth activity log is not on: it needs AUTH_OAUTH_SERVER, the server's apps "
                "installed and STAPEL_AUTH['OAUTH_SERVER']['ACTIVITY_TOPIC']."
            )
        return [topic]

    def handle_event(self, event: Event) -> None:
        from stapel_auth.oauth_server.activity import consume, forget_if_due

        consume(event)
        forget_if_due()
