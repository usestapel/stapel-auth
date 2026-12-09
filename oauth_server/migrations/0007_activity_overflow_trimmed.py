from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('stapel_auth_oauth_server', '0006_redeemed_code_application'),
    ]

    operations = [
        migrations.AddField(
            model_name='connection',
            name='activity_trimmed',
            field=models.PositiveIntegerField(default=0),
        ),
        migrations.AddField(
            model_name='connection',
            name='activity_trimmed_last_at',
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.AlterField(
            model_name='connectionactivity',
            name='outcome',
            field=models.CharField(choices=[('ok', 'ok'), ('refused', 'refused'), ('error', 'error'), ('overflow', 'overflow')], max_length=8),
        ),
    ]
