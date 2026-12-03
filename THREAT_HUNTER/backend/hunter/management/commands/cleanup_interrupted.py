"""python manage.py cleanup_interrupted [--delete-partial-flows]
After a crash/restart no worker thread survives. This marks jobs stuck in queued/running and monitoring sessions stuck in
starting/running/recovering as failed/stopped so they never look alive. Completed jobs are NEVER touched.
NOTE: dataset jobs are not resumable; re-run them (alerts are de-duplicated by fingerprint)."""
from django.core.management.base import BaseCommand
from django.utils import timezone

from hunter.models import MonitoringSession, NetworkFlow, ProcessingJob


class Command(BaseCommand):
    def add_arguments(self, p):
        p.add_argument("--delete-partial-flows", action="store_true", help="delete stored flows of the interrupted jobs")

    def handle(self, *a, **o):
        stuck = list(ProcessingJob.objects.filter(status__in=["queued", "running"]).values_list("id", flat=True))
        ProcessingJob.objects.filter(id__in=stuck).update(status="failed", error="Interrupted (backend stopped). Re-run the dataset.", finished_at=timezone.now())
        if o["delete_partial_flows"] and stuck:
            NetworkFlow.objects.filter(job_id__in=stuck).delete()
        s = MonitoringSession.objects.filter(status__in=["starting", "running", "recovering"]).update(status="stopped", stopped_at=timezone.now(), error="Interrupted (backend stopped).")
        self.stdout.write(f"jobs marked failed: {stuck}; monitoring sessions marked stopped: {s}")
