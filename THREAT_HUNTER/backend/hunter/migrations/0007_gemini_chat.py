from django.conf import settings
from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):
    dependencies = [("hunter", "0006_false_positive_fingerprint_terminal"), migrations.swappable_dependency(settings.AUTH_USER_MODEL)]
    operations = [
        migrations.CreateModel(name="ChatConversation", fields=[
            ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
            ("title", models.CharField(default="New conversation", max_length=200)),
            ("module", models.CharField(blank=True, default="", max_length=30)),
            ("created_at", models.DateTimeField(auto_now_add=True)),
            ("updated_at", models.DateTimeField(auto_now=True, db_index=True)),
            ("owner", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="chat_conversations", to=settings.AUTH_USER_MODEL)),
        ], options={"ordering": ["-updated_at", "-id"]}),
        migrations.CreateModel(name="ChatMessage", fields=[
            ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
            ("role", models.CharField(choices=[("user", "User"), ("assistant", "Assistant")], max_length=10)),
            ("content", models.TextField()),
            ("status", models.CharField(default="ok", max_length=10)),
            ("error_code", models.CharField(blank=True, default="", max_length=40)),
            ("model_name", models.CharField(blank=True, default="", max_length=80)),
            ("module", models.CharField(blank=True, default="", max_length=30)),
            ("context_used", models.JSONField(default=list)),
            ("notes", models.JSONField(default=list)),
            ("created_at", models.DateTimeField(auto_now_add=True)),
            ("conversation", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="messages", to="hunter.chatconversation")),
        ], options={"ordering": ["id"]}),
    ]
