import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('stapel_auth_oauth_server', '0003_connection'),
    ]

    operations = [
        migrations.AddField(
            model_name='connection',
            name='notice_suppressed_at',
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.CreateModel(
            name='PendingRevocation',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('jti', models.CharField(max_length=64, unique=True)),
                ('expires_at', models.DateTimeField(db_index=True)),
                ('recorded_at', models.DateTimeField()),
                ('connection', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='pending_revocations', to='stapel_auth_oauth_server.connection')),
            ],
            options={
                'verbose_name': 'pending delegated-token revocation',
            },
        ),
    ]
