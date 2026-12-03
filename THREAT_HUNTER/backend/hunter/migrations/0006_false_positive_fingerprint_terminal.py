from django.db import migrations, models
from django.db.models import Q

class Migration(migrations.Migration):
    dependencies = [("hunter", "0005_alert_false_positive_assignment")]
    operations = [
        migrations.RemoveConstraint(model_name="threatalert", name="one_unresolved_alert_per_fingerprint"),
        migrations.AddConstraint(model_name="threatalert", constraint=models.UniqueConstraint(
            fields=("fingerprint",), condition=~Q(status__in=["resolved", "false_positive"]),
            name="one_unresolved_alert_per_fingerprint")),
    ]
