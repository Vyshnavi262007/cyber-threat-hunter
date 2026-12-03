"""Focused checks for hybrid-cloud parsing and the persisted agent workflow.
Run from backend: python manage.py test alerts.test_platform_cloud_agents
"""
from django.test import TestCase
from django.urls import reverse
from rest_framework.test import APIClient
from alerts.models import AgentExecution, CloudFlowRecord
from integrations.cloud.aws_vpc_flow_logs import parse_text

SAMPLE = "2 123456789012 eni-abc 10.0.0.1 10.0.0.2 49153 443 6 10 5000 1700000000 1700000060 ACCEPT OK"


class AwsFlowParserTests(TestCase):
    def test_standard_v2_record_normalizes(self):
        record = parse_text(SAMPLE)[0]
        self.assertEqual(record["source_ip"], "10.0.0.1")
        self.assertEqual(record["destination_port"], 443)
        self.assertEqual(record["duration_seconds"], 60)
        self.assertEqual(record["scoring_status"], "not_scored")

    def test_rejects_bad_ip_and_negative_values(self):
        with self.assertRaises(ValueError):
            parse_text(SAMPLE.replace("10.0.0.1", "bad-ip"))
        with self.assertRaises(ValueError):
            parse_text(SAMPLE.replace(" 10 5000 ", " -1 5000 "))

    def test_skipdata_is_not_usable(self):
        record = parse_text(SAMPLE.replace("ACCEPT OK", "ACCEPT SKIPDATA"))[0]
        self.assertFalse(record["usable"])


class PlatformApiTests(TestCase):
    def setUp(self):
        self.client = APIClient()

    def test_aws_import_persists_normalized_record(self):
        response = self.client.post(reverse("aws-flow-ingest"), {"text": SAMPLE}, format="json")
        self.assertEqual(response.status_code, 201, response.data)
        self.assertEqual(response.data["stored"], 1)
        record = CloudFlowRecord.objects.get()
        self.assertEqual(record.collection_mode, "uploaded_export")
        self.assertEqual(record.destination_port, 443)

    def test_invalid_import_does_not_write_partial_records(self):
        response = self.client.post(reverse("aws-flow-ingest"), {"text": SAMPLE + "\ninvalid"}, format="json")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(CloudFlowRecord.objects.count(), 0)

    def test_agent_run_is_persisted_and_returns_six_stages(self):
        response = self.client.post(reverse("run-agents"), {}, format="json")
        self.assertEqual(response.status_code, 201, response.data)
        self.assertEqual(len(response.data["agents"]), 6)
        self.assertEqual(AgentExecution.objects.count(), 1)
        self.assertEqual(response.data["summary"]["agents_completed"], 6)

    def test_latest_agent_execution_is_newest(self):
        AgentExecution.objects.create(result={"run": 1})
        AgentExecution.objects.create(result={"run": 2})
        response = self.client.get(reverse("agent-status"))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["latest_execution"]["result"], {"run": 2})
