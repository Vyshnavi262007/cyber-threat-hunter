"""python manage.py process_dataset <file.csv> [--max-rows N] [--no-agents]
Registers a CSV (must be inside data/ or data/uploads) and runs the same background job logic synchronously; prints the summary."""
import json
from pathlib import Path

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from hunter.models import ProcessingJob
from hunter.services import jobs
from hunter.views import _register


class Command(BaseCommand):
    def add_arguments(self, p):
        p.add_argument("path")
        p.add_argument("--max-rows", type=int, default=0)
        p.add_argument("--no-agents", action="store_true")

    def handle(self, *a, **o):
        path = Path(o["path"]).resolve()
        if not path.is_file():
            raise CommandError(f"File not found: {path}")
        from django.contrib.auth.models import User
        user = User.objects.filter(is_superuser=True).first() or User.objects.create_user("cli")
        ds = _register(path, path.name, "server_file", user)
        if ds.status == "invalid":
            raise CommandError("Dataset failed validation: " + json.dumps(ds.validation))
        job = ProcessingJob.objects.create(dataset=ds, params={"max_rows": o["max_rows"] or None, "run_agents": not o["no_agents"]}, created_by=user)
        jobs.run_job(job.id)
        job.refresh_from_db()
        self.stdout.write(f"job {job.id}: {job.status} {job.error}")
        self.stdout.write(json.dumps(job.summary, indent=2, default=str))
