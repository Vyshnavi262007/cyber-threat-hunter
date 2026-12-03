from django.db import migrations, models

class Migration(migrations.Migration):
    dependencies = [("alerts", "0003_investigationrun_auditevent")]
    operations = [
        migrations.CreateModel(name="CloudFlowRecord", fields=[
            ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
            ("source", models.CharField(choices=[("aws_vpc_flow_logs", "AWS VPC Flow Logs"), ("on_prem", "On-premises")], db_index=True, max_length=32)),
            ("collected_at", models.DateTimeField(auto_now_add=True, db_index=True)),
            ("source_ip", models.GenericIPAddressField()), ("destination_ip", models.GenericIPAddressField()),
            ("source_port", models.PositiveIntegerField()), ("destination_port", models.PositiveIntegerField(db_index=True)),
            ("protocol", models.PositiveIntegerField()), ("packets", models.PositiveBigIntegerField()),
            ("bytes", models.PositiveBigIntegerField()), ("action", models.CharField(max_length=10)),
            ("duration_seconds", models.PositiveBigIntegerField()), ("collection_mode", models.CharField(default="fixture_or_export", max_length=32)),
            ("raw_metadata", models.JSONField(default=dict)),
        ]),
        migrations.CreateModel(name="AgentExecution", fields=[
            ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
            ("created_at", models.DateTimeField(auto_now_add=True, db_index=True)),
            ("status", models.CharField(default="completed", max_length=16)),
            ("trigger", models.CharField(default="manual_dashboard_run", max_length=40)),
            ("result", models.JSONField(default=dict)),
        ]),
    ]
