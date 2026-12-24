"""Whether the database is behind the installed code, for read-first commands."""
from django.core.management.base import CommandError

#: Exit code of a command that needs the current schema and does not find it.
EXIT_UNMIGRATED = 4


def require_migrated(command: str) -> None:
    """Stop *command* with one line and exit code 4 while this package or the
    user model has unapplied migrations, instead of a database error."""
    from django.contrib.auth import get_user_model
    from django.db import DEFAULT_DB_ALIAS, connections
    from django.db.migrations.executor import MigrationExecutor

    from stapel_auth.models import AuthenticatorChangeRequest

    executor = MigrationExecutor(connections[DEFAULT_DB_ALIAS])
    labels = {AuthenticatorChangeRequest._meta.app_label, get_user_model()._meta.app_label}
    targets = [node for node in executor.loader.graph.leaf_nodes() if node[0] in labels]
    waiting = [f"{m.app_label}.{m.name}" for m, backwards in executor.migration_plan(targets) if not backwards]
    if waiting:
        raise CommandError(
            f"{command} reads what `migrate` adds. Not applied yet: "
            f"{', '.join(waiting)}. Run `manage.py migrate` first; nothing was read or changed.",
            returncode=EXIT_UNMIGRATED,
        )
