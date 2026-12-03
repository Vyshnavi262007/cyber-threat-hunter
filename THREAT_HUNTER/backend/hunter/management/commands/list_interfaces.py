"""python manage.py list_interfaces - shows capture capabilities and interfaces (no capture is started)."""
import json

from django.core.management.base import BaseCommand

from capture.providers import capabilities, list_interfaces


class Command(BaseCommand):
    def handle(self, *a, **o):
        self.stdout.write(json.dumps(capabilities(), indent=2))
        for i in list_interfaces():
            self.stdout.write(f"  {i['id']}  {i.get('description','')}  {i.get('ip','')}  [{i['provider']}]")
