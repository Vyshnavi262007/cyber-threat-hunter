"""python manage.py bootstrap  -> creates role users (admin/analyst/viewer) and registers model versions.
Passwords come from ADMIN_PASSWORD / ANALYST_PASSWORD / VIEWER_PASSWORD or are generated and printed ONCE."""
import os
import secrets

from django.contrib.auth.models import Group, User
from django.core.management.base import BaseCommand

from hunter.services.registry import sync_model_registry


class Command(BaseCommand):
    help = "Create default role users and register model versions."

    def add_arguments(self, parser):
        parser.add_argument("--credentials-file", default="")

    def handle(self, *a, **o):
        Group.objects.get_or_create(name="analyst")
        lines = []
        for name, env in (("admin", "ADMIN_PASSWORD"), ("analyst", "ANALYST_PASSWORD"), ("viewer", "VIEWER_PASSWORD")):
            if User.objects.filter(username=name).exists():
                continue
            pw = os.environ.get(env) or secrets.token_urlsafe(12)
            u = User.objects.create_user(name, password=pw)
            if name == "admin":
                u.is_superuser = u.is_staff = True; u.save()
            if name == "analyst":
                u.groups.add(Group.objects.get(name="analyst"))
            lines.append(f"{name}: {pw}")
        if lines:
            self.stdout.write("Created users (shown once):\n" + "\n".join(lines))
            if o["credentials_file"]:
                open(o["credentials_file"], "w", encoding="utf-8").write("\n".join(lines) + "\n")
                self.stdout.write(f"Credentials also saved to {o['credentials_file']} (keep private, do not commit).")
        else:
            self.stdout.write("Users already exist.")
        self.stdout.write(f"Registered model versions: {sync_model_registry()}")
