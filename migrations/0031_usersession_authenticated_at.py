from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('authentication', '0030_usersession_expiry_announced_at'),
    ]

    operations = [
        migrations.AddField(
            model_name='usersession',
            name='authenticated_at',
            field=models.DateTimeField(blank=True, null=True),
        ),
    ]
