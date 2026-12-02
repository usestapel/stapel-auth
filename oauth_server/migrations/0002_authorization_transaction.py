from django.conf import settings
from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):

    dependencies = [
        ('stapel_auth_oauth_server', '0001_redeemed_authorization_code'),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.CreateModel(
            name='AuthorizationTransaction',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('id_checksum', models.CharField(max_length=64, unique=True)),
                ('session_binding', models.CharField(max_length=64)),
                ('client_id', models.CharField(max_length=255)),
                ('request', models.JSONField()),
                ('created', models.DateTimeField()),
                ('expires', models.DateTimeField(db_index=True)),
                ('user', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='+', to=settings.AUTH_USER_MODEL)),
            ],
            options={
                'verbose_name': 'authorization transaction',
            },
        ),
    ]
