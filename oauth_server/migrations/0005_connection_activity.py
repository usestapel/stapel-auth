import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('stapel_auth_oauth_server', '0004_pending_revocation_notice_suppressed'),
    ]

    operations = [
        migrations.CreateModel(
            name='ConsumedAccessRecord',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('event_id', models.UUIDField(unique=True)),
                ('consumed_at', models.DateTimeField(db_index=True)),
            ],
            options={
                'verbose_name': 'consumed access record',
            },
        ),
        migrations.CreateModel(
            name='ConnectionActivity',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('bucket', models.DateTimeField()),
                ('service', models.CharField(max_length=64)),
                ('route', models.CharField(blank=True, default='', max_length=128)),
                ('object_id', models.CharField(blank=True, default='', max_length=36)),
                ('workspace_id', models.CharField(blank=True, default='', max_length=36)),
                ('outcome', models.CharField(choices=[('ok', 'ok'), ('refused', 'refused'), ('error', 'error')], max_length=8)),
                ('count', models.PositiveIntegerField(default=1)),
                ('first_at', models.DateTimeField()),
                ('last_at', models.DateTimeField()),
                ('connection', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, db_index=False, related_name='activity', to='stapel_auth_oauth_server.connection')),
            ],
            options={
                'verbose_name': 'connection activity',
                'indexes': [models.Index(fields=['bucket'], name='stapel_oas_activity_bucket')],
                'constraints': [models.UniqueConstraint(fields=('connection', 'bucket', 'service', 'route', 'object_id', 'workspace_id', 'outcome'), name='stapel_oas_activity_row')],
            },
        ),
    ]
