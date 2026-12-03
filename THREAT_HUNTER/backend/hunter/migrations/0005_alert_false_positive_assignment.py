from django.conf import settings
from django.db import migrations, models
import django.db.models.deletion

class Migration(migrations.Migration):
    dependencies = [("hunter", "0004_evaluation_xai_intel"), migrations.swappable_dependency(settings.AUTH_USER_MODEL)]
    operations = [
        migrations.AlterField(model_name="threatalert", name="status", field=models.CharField(choices=[("new","New"),("acknowledged","Acknowledged"),("investigating","Investigating"),("resolved","Resolved"),("false_positive","False Positive")], db_index=True, default="new", max_length=14)),
        migrations.AddField(model_name="investigation", name="assigned_to", field=models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name="assigned_threat_investigations", to=settings.AUTH_USER_MODEL)),
    ]
