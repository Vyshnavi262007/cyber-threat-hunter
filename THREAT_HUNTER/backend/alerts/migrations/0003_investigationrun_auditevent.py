from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):
    dependencies = [("alerts", "0002_alertanalysis_alertinvestigation")]
    operations = [
        migrations.CreateModel(
            name="InvestigationRun",
            fields=[("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                    ("created_at", models.DateTimeField(auto_now_add=True, db_index=True)),
                    ("playbook_version", models.CharField(default="1.0", max_length=20)),
                    ("result", models.JSONField()),
                    ("alert", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="investigation_runs", to="alerts.alert"))],
            options={"ordering": ["-id"]},
        ),
        migrations.CreateModel(
            name="InvestigationAuditEvent",
            fields=[("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                    ("created_at", models.DateTimeField(auto_now_add=True, db_index=True)),
                    ("event_type", models.CharField(max_length=40)),
                    ("actor_type", models.CharField(default="system", max_length=20)),
                    ("details", models.JSONField(default=dict)),
                    ("alert", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="audit_events", to="alerts.alert"))],
            options={"ordering": ["-id"]},
        ),
    ]
