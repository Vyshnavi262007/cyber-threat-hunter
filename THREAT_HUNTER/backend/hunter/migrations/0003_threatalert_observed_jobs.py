from django.db import migrations, models
import re


def backfill_primary_job(apps, schema_editor):
    Alert = apps.get_model("hunter", "ThreatAlert")
    db = schema_editor.connection.alias
    alert_through = Alert._meta.get_field("observed_jobs").remote_field.through
    rows = Alert.objects.using(db).exclude(job_id=None).values_list("id", "job_id").iterator(chunk_size=1000)
    alert_through.objects.using(db).bulk_create(
        [alert_through(threatalert_id=alert_id, processingjob_id=job_id) for alert_id, job_id in rows],
        ignore_conflicts=True, batch_size=1000,
    )
    Investigation = apps.get_model("hunter", "Investigation")
    workflow_through = Investigation._meta.get_field("observed_workflows").remote_field.through
    workflows = Investigation.objects.using(db).exclude(workflow_id=None).values_list("id", "workflow_id").iterator(chunk_size=1000)
    workflow_through.objects.using(db).bulk_create(
        [workflow_through(investigation_id=investigation_id, workflowrun_id=workflow_id)
         for investigation_id, workflow_id in workflows],
        ignore_conflicts=True, batch_size=1000,
    )
    # Earlier versions reassigned Alert.job on each reprocessing run, but kept an
    # AlertAction note with the workflow execution_id for every create/update. Recover
    # those historical job/workflow links where the audit note and workflow row exist.
    Workflow = apps.get_model("hunter", "WorkflowRun")
    Action = apps.get_model("hunter", "AlertAction")
    workflows_by_execution = {
        execution_id: (workflow_id, job_id)
        for workflow_id, execution_id, job_id in Workflow.objects.using(db).exclude(job_id=None)
        .values_list("id", "execution_id", "job_id").iterator(chunk_size=1000)
    }
    investigation_by_alert = dict(Investigation.objects.using(db).values_list("alert_id", "id"))
    alert_pairs = set()
    investigation_pairs = set()
    for alert_id, note in Action.objects.using(db).exclude(note="").values_list("alert_id", "note").iterator(chunk_size=1000):
        match = re.search(r"workflow\s+([A-Za-z0-9-]+)", note or "")
        if not match:
            continue
        recovered = workflows_by_execution.get(match.group(1))
        if not recovered:
            continue
        workflow_id, job_id = recovered
        alert_pairs.add((alert_id, job_id))
        investigation_id = investigation_by_alert.get(alert_id)
        if investigation_id:
            investigation_pairs.add((investigation_id, workflow_id))
    alert_through.objects.using(db).bulk_create(
        [alert_through(threatalert_id=alert_id, processingjob_id=job_id) for alert_id, job_id in alert_pairs],
        ignore_conflicts=True, batch_size=1000,
    )
    workflow_through.objects.using(db).bulk_create(
        [workflow_through(investigation_id=investigation_id, workflowrun_id=workflow_id)
         for investigation_id, workflow_id in investigation_pairs],
        ignore_conflicts=True, batch_size=1000,
    )


class Migration(migrations.Migration):
    dependencies = [("hunter", "0002_flow_rule_flag")]
    operations = [
        migrations.AddField(
            model_name="threatalert",
            name="observed_jobs",
            field=models.ManyToManyField(blank=True, related_name="observed_alerts", to="hunter.processingjob"),
        ),
        migrations.AddField(
            model_name="investigation",
            name="observed_workflows",
            field=models.ManyToManyField(blank=True, related_name="observed_investigations", to="hunter.workflowrun"),
        ),
        migrations.RunPython(backfill_primary_job, migrations.RunPython.noop),
    ]
