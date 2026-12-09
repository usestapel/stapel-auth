from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('stapel_auth_oauth_server', '0007_activity_overflow_trimmed'),
    ]

    operations = [
        migrations.AddField(
            model_name='connection',
            name='notice_attempted_at',
            field=models.DateTimeField(blank=True, null=True),
        ),
    ]
