from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('stapel_auth_oauth_server', '0005_connection_activity'),
    ]

    operations = [
        migrations.AddField(
            model_name='redeemedauthorizationcode',
            name='application_pk',
            field=models.BigIntegerField(blank=True, null=True),
        ),
    ]
