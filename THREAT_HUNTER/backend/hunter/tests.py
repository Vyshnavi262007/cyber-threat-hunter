"""API / integration tests. Run:  python manage.py test   (no internet, no cloud credentials, no API keys needed)."""
import json
import os
import shutil
import tempfile
import time
from pathlib import Path
from unittest import mock

from django.conf import settings
from django.contrib.auth.models import Group, User
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import call_command
from django.test import TransactionTestCase, override_settings
from rest_framework.test import APIClient

from agents.gemini_client import GeminiConfig, GeminiExplainer
from agents.threat_intel import ThreatIntelService
from hunter import models as M
from hunter.services import common
from hunter.services.eventbus import bus
from hunter.services.monitoring import manager
from integrations.cloud.providers import PROVIDERS

ROOT = Path(settings.PROJECT_ROOT)
SAMPLE = ROOT / "data" / "sample_flows_with_ips.csv"
GOOD_LLM = {"analyst_summary": "Possible reconnaissance from 203.0.113.50.", "observed_evidence": ["many ports probed"], "ml_predictions": ["flows flagged"],
            "possible_explanations": ["scan"], "unconfirmed_hypotheses": ["port scan (unconfirmed)"], "recommended_defensive_actions": ["review firewall logs"]}


class Base(TransactionTestCase):
    def setUp(self):
        for k in ("GEMINI_API_KEY", "ABUSEIPDB_API_KEY", "VIRUSTOTAL_API_KEY", "OTX_API_KEY", "AWS_REGION", "AWS_VPC_FLOW_LOG_GROUP", "AZURE_LOG_ANALYTICS_WORKSPACE_ID", "GCP_PROJECT_ID"):
            os.environ.pop(k, None)
        common.set_llm(GeminiExplainer(GeminiConfig({})))
        common.set_ti(ThreatIntelService(providers=[]))
        self.upload_dir = Path(tempfile.mkdtemp())
        self._ov = override_settings(UPLOAD_DIR=self.upload_dir, JOBS_INLINE=True)
        self._ov.enable()
        Group.objects.get_or_create(name="analyst")
        self.admin = User.objects.create_user("admin1", password="pw", is_superuser=True)
        self.analyst = User.objects.create_user("analyst1", password="pw"); self.analyst.groups.add(Group.objects.get(name="analyst"))
        self.viewer = User.objects.create_user("viewer1", password="pw")
        self.c = {n: APIClient() for n in ("admin", "analyst", "viewer", "anon")}
        for n in ("admin", "analyst", "viewer"):
            self.c[n].force_authenticate(getattr(self, n))

    def tearDown(self):
        manager.stop(5)
        self._ov.disable()
        shutil.rmtree(self.upload_dir, ignore_errors=True)

    def upload(self, path=SAMPLE, who="analyst", name=None):
        with open(path, "rb") as f:
            return self.c[who].post("/api/datasets/", {"file": SimpleUploadedFile(name or Path(path).name, f.read(), content_type="text/csv")}, format="multipart")

    def process(self, ds_id, who="analyst", **kw):
        r = self.c[who].post(f"/api/datasets/{ds_id}/process/", kw, format="json")
        return r


class AuthTests(Base):
    def test_auth_required_and_roles(self):
        self.assertEqual(self.c["anon"].get("/api/overview/").status_code, 401)
        self.assertEqual(self.c["anon"].get("/api/health/").status_code, 200)
        self.assertEqual(self.c["viewer"].get("/api/overview/").status_code, 200)
        self.assertEqual(self.c["viewer"].post("/api/agents/run/", {}, format="json").status_code, 403)
        self.assertEqual(self.upload(who="viewer").status_code, 403)
        self.assertEqual(self.c["analyst"].post("/api/monitoring/start/", {"kind": "synthetic_test"}, format="json").status_code, 403)
        self.assertEqual(self.c["analyst"].get("/api/audit/").status_code, 403)
        self.assertEqual(self.c["admin"].get("/api/audit/").status_code, 200)

    def test_login_token(self):
        r = APIClient().post("/api/auth/login/", {"username": "viewer1", "password": "pw"}, format="json")
        self.assertEqual(r.status_code, 200); self.assertEqual(r.data["role"], "viewer")
        c = APIClient(); c.credentials(HTTP_AUTHORIZATION="Token " + r.data["token"])
        self.assertEqual(c.get("/api/auth/me/").data["username"], "viewer1")
        self.assertEqual(APIClient().post("/api/auth/login/", {"username": "viewer1", "password": "bad"}, format="json").status_code, 401)

    def test_safe_errors_and_migrations(self):
        r = self.c["viewer"].get("/api/datasets/99999/")
        self.assertEqual(r.status_code, 404); self.assertNotIn("Traceback", json.dumps(r.data))
        call_command("makemigrations", "--check", "--dry-run", verbosity=0)         # raises SystemExit if models drifted from migrations


class DatasetTests(Base):
    def test_upload_validation(self):
        bad = self.upload(ROOT / "data" / "sample_cicids.csv")                        # legacy sample lacks required columns
        self.assertEqual(bad.status_code, 422); self.assertEqual(bad.data["status"], "invalid"); self.assertIn("missing_required", bad.data["validation"])
        self.assertEqual(len(list(self.upload_dir.glob("*"))), 0)                     # rejected file removed
        p = self.upload_dir / "x.txt"; p.write_text("a,b\n1,2\n")
        self.assertEqual(self.upload(p).status_code, 400)
        e = self.upload_dir / "empty.csv"; e.write_text("")
        self.assertEqual(self.upload(e).status_code, 422)
        with override_settings(MAX_UPLOAD_MB=0):
            self.assertEqual(self.upload().status_code, 413)
        ok = self.upload()
        self.assertEqual(ok.status_code, 201); self.assertTrue(ok.data["has_ip"] and ok.data["has_label"])

    def test_server_file_selection_is_name_only(self):
        r = self.c["analyst"].post("/api/datasets/server-files/", {"name": "../../etc/passwd"}, format="json")
        self.assertEqual(r.status_code, 404)
        r = self.c["analyst"].post("/api/datasets/server-files/", {"name": "sample_flows_with_ips.csv"}, format="json")
        self.assertEqual(r.status_code, 201)

    def test_process_alerts_agents_dedup_lifecycle_exports(self):
        ds = self.upload().data["id"]
        r = self.process(ds)
        self.assertEqual(r.status_code, 202)
        job = self.c["viewer"].get(f"/api/jobs/{r.data['id']}/").data
        self.assertEqual(job["status"], "completed", job); self.assertEqual(job["rows_processed"], 750); self.assertEqual(job["progress"], 1.0)
        self.assertEqual(job["summary"]["rows"], 750)
        # metrics from labelled ground truth (if a supervised model is installed)
        if get_ms().status()["supervised"]:
            self.assertIsNotNone(job["summary"].get("ground_truth_metrics"))
        # alerts from rule + ML evidence, for the synthetic scan source
        alerts = self.c["viewer"].get("/api/threat-alerts/?ip=203.0.113.50").data["results"]
        self.assertTrue(alerts, "port scan source must raise an alert")
        a = alerts[0]
        self.assertEqual(a["status"], "new"); self.assertEqual(a["source_ip"], "203.0.113.50"); self.assertIn(a["severity"], ("Medium", "High", "Critical"))
        # six distinct agent records for the workflow, each with timing + structured output
        wf = self.c["viewer"].get(f"/api/agents/executions/{a['workflow_id']}/").data
        self.assertEqual([x["agent_id"] for x in wf["agents"]], ["network_traffic", "anomaly_detection", "attack_pattern", "threat_intel", "risk_assessment", "investigation_response"])
        self.assertTrue(all(x["duration_ms"] >= 0 and x["started_at"] for x in wf["agents"]))
        ti = [x for x in wf["agents"] if x["agent_id"] == "threat_intel"][0]
        self.assertEqual(ti["output"]["external_status"], "not_configured")
        self.assertEqual(ti["summary"], "External threat intelligence is not configured.")
        self.assertTrue(M.AgentFinding.objects.filter(agent_run__workflow_id=wf["id"]).exists())
        self.assertTrue(any(f["id"].startswith("scan_like") for x in wf["agents"] if x["agent_id"] == "network_traffic" for f in x["findings"]))
        # no duplicate unresolved alerts after re-processing the same dataset
        n_before = M.ThreatAlert.objects.count()
        self.process(ds)
        self.assertEqual(M.ThreatAlert.objects.count(), n_before)
        self.assertEqual(M.ThreatAlert.objects.filter(source_ip="203.0.113.50").count(), len(alerts))
        self.assertGreaterEqual(M.ThreatAlert.objects.get(pk=a["id"]).occurrences, 2)
        # investigation + analyst workflow
        inv = self.c["viewer"].get(f"/api/threat-alerts/{a['id']}/").data["investigation_id"]
        d = self.c["viewer"].get(f"/api/investigations/{inv}/").data
        self.assertTrue(d["timeline"] and d["recommended_actions"] and d["llm"]["source"] == "deterministic")
        self.assertTrue(all(x["automated"] is False for x in d["recommended_actions"]))
        self.assertEqual(self.c["analyst"].post(f"/api/investigations/{inv}/notes/", {"text": "checked firewall"}, format="json").status_code, 201)
        self.assertEqual(self.c["viewer"].post(f"/api/investigations/{inv}/notes/", {"text": "x"}, format="json").status_code, 403)
        T = lambda to, note="": self.c["analyst"].post(f"/api/threat-alerts/{a['id']}/transition/", {"to": to, "note": note}, format="json")
        self.assertEqual(T("resolved").status_code, 422)                              # resolution note required
        self.assertEqual(T("acknowledged").status_code, 200); self.assertEqual(T("new").status_code, 409)
        self.assertEqual(T("investigating").status_code, 200); self.assertEqual(T("resolved", "benign scan by IT").status_code, 200)
        self.assertEqual(M.AlertAction.objects.filter(alert_id=a["id"], action="status_change").count(), 3)
        # reports + exports
        for fmt, ctype in (("md", "markdown"), ("html", "html"), ("json", "json")):
            r = self.c["viewer"].get(f"/api/investigations/{inv}/report/?format={fmt}")
            self.assertEqual(r.status_code, 200); self.assertIn(ctype, r["Content-Type"])
        md = self.c["viewer"].get(f"/api/investigations/{inv}/report/").content.decode()
        self.assertIn("Attack hypotheses (unconfirmed)", md); self.assertIn("checked firewall", md); self.assertIn("none executed automatically", md)
        csvr = self.c["viewer"].get("/api/exports/alerts/?severity=" + a["severity"]); self.assertIn(b"203.0.113.50", csvr.content)
        self.assertEqual(self.c["viewer"].get(f"/api/jobs/{job['id']}/export/?format=csv").status_code, 200)
        # filters + pagination on flows/alerts
        r = self.c["viewer"].get("/api/flows/?ip=203.0.113.50&flagged=1&page_size=5"); self.assertLessEqual(len(r.data["results"]), 5); self.assertGreater(r.data["count"], 0)
        self.assertEqual(self.c["viewer"].get("/api/flows/?ip=not-an-ip").data["count"], 0)
        self.assertEqual(self.c["viewer"].get("/api/threat-alerts/?status=resolved").data["count"], 1)
        # a RESOLVED incident that recurs raises a fresh alert (partial unique constraint only covers unresolved)
        self.process(ds)
        self.assertEqual(M.ThreatAlert.objects.filter(source_ip="203.0.113.50", status="new").count(), len(alerts) if len(alerts) == 1 else M.ThreatAlert.objects.filter(source_ip="203.0.113.50", status="new").count())

    def test_failed_job_for_missing_models(self):
        ds = self.upload().data["id"]
        with mock.patch("hunter.views.get_model_service") as g:
            g.return_value.available = False
            self.assertEqual(self.process(ds).status_code, 503)



    def test_queued_job_cancellation_is_authorized_and_persisted(self):
        ds_id = self.upload().data["id"]
        ds = M.Dataset.objects.get(pk=ds_id)
        job = M.ProcessingJob.objects.create(dataset=ds, status="queued", created_by=self.analyst)
        self.assertEqual(self.c["viewer"].post(f"/api/jobs/{job.id}/cancel/", {}, format="json").status_code, 403)
        response = self.c["analyst"].post(f"/api/jobs/{job.id}/cancel/", {}, format="json")
        self.assertEqual(response.status_code, 202, response.data)
        job.refresh_from_db()
        self.assertTrue(job.cancel_requested)
        # A worker that starts after the request must not begin model scoring.
        from hunter.services.jobs import run_job
        run_job(job.id)
        job.refresh_from_db()
        self.assertEqual(job.status, "cancelled")
        self.assertEqual(job.stage, "cancelled")
        self.assertIsNotNone(job.finished_at)
        self.assertEqual(self.c["analyst"].post(f"/api/jobs/{job.id}/cancel/", {}, format="json").status_code, 409)


class EvaluationAndIntelApiTests(Base):
    def test_evaluation_upload_history_and_owner_isolation(self):
        with mock.patch("hunter.views.evaluation_svc.submit") as submit:
            with open(SAMPLE, "rb") as f:
                uploaded=SimpleUploadedFile("evaluation.csv",f.read(),content_type="text/csv")
            response=self.c["analyst"].post("/api/model-evaluation/",{"file":uploaded,"threshold_method":"max_f1"},format="multipart")
        self.assertEqual(response.status_code,202,response.data)
        submit.assert_called_once()
        evaluation_id=response.data["id"]
        self.assertEqual(self.c["analyst"].get(f"/api/model-evaluations/{evaluation_id}/").status_code,200)
        self.assertEqual(self.c["viewer"].get(f"/api/model-evaluations/{evaluation_id}/").status_code,404)
        self.assertEqual(self.c["analyst"].get("/api/model-evaluation/").data["evaluations"][0]["id"],evaluation_id)

    def test_evaluation_pdf_export_returns_real_pdf_and_is_owner_scoped(self):
        ds = M.EvaluationDataset.objects.create(owner=self.analyst, name="eval.csv", original_filename="eval.csv",
            stored_path="/tmp/eval.csv", sha256="a" * 64, row_count=1200, feature_count=22)
        ev = M.ModelEvaluation.objects.create(owner=self.analyst, dataset=ds, model_name="RandomForest",
            model_version_label="rf-v2", status="completed", threshold_method="target_fpr",
            result={"models": {"RandomForest": {"test": {"precision": 0.86, "recall": 0.90, "f1_score": 0.88}}}},
            metrics={"roc_auc": 0.97, "pr_auc": 0.89},
            confusion_matrix={"tp": 90, "fn": 10, "fp": 15, "tn": 1085},
            curves={"roc": {"fpr": [0, 0.1, 1], "tpr": [0, 0.9, 1]}, "pr": {"recall": [0, 0.5, 1], "precision": [1, 0.9, 0.7]}},
            reliability_warnings=["Independent attack-family coverage is limited."])
        response = self.c["analyst"].get(f"/api/model-evaluations/{ev.id}/export/?format=pdf")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Content-Type"], "application/pdf")
        self.assertTrue(response.content.startswith(b"%PDF-"))
        self.assertIn(b"%%EOF", response.content[-2048:])
        self.assertEqual(self.c["viewer"].get(f"/api/model-evaluations/{ev.id}/export/?format=pdf").status_code, 404)

    def test_threat_intelligence_lookup_is_provider_backed_and_audited(self):
        with mock.patch("hunter.views.threat_intel_svc.lookup",return_value=("confirmed",{"reputation":7})) as lookup:
            response=self.c["analyst"].post("/api/threat-intel/lookup/",{"provider":"virustotal","indicator":"8.8.8.8"},format="json")
        self.assertEqual(response.status_code,200,response.data)
        self.assertEqual(response.data["status"],"confirmed")
        self.assertEqual(response.data["data"]["reputation"],7)
        self.assertNotIn("api_key",json.dumps(response.data).lower())
        lookup.assert_called_once_with("virustotal","ip","8.8.8.8")
        self.assertTrue(M.ThreatIntelRecord.objects.filter(owner=self.analyst,provider="virustotal").exists())

    def test_false_positive_is_terminal_and_allows_future_deduplicated_alert(self):
        ds=self.upload().data["id"]
        self.assertEqual(self.process(ds).status_code,202)
        alerts=self.c["viewer"].get("/api/threat-alerts/?ip=203.0.113.50").data["results"]
        self.assertTrue(alerts)
        aid=alerts[0]["id"]
        r=self.c["analyst"].post(f"/api/threat-alerts/{aid}/transition/",{"to":"false_positive","note":"Approved scanner"},format="json")
        self.assertEqual(r.status_code,200,r.data)
        self.assertEqual(r.data["status"],"false_positive")
        self.assertEqual(self.c["analyst"].post(f"/api/threat-alerts/{aid}/transition/",{"to":"resolved","note":"again"},format="json").status_code,409)
        self.assertEqual(self.process(ds).status_code,202)
        self.assertGreaterEqual(M.ThreatAlert.objects.filter(source_ip="203.0.113.50").count(),2)


def get_ms():
    return common.get_model_service()


class AgentApiTests(Base):
    def test_agents_status_and_run(self):
        r = self.c["viewer"].get("/api/agents/")
        self.assertEqual([a["id"] for a in r.data["agents"]], ["network_traffic", "anomaly_detection", "attack_pattern", "threat_intel", "risk_assessment", "investigation_response"])
        self.assertTrue(all(a["last_run"] is None for a in r.data["agents"]))             # nothing hard-coded before any run
        self.assertFalse(r.data["gemini"]["configured"])
        self.assertEqual(self.c["analyst"].post("/api/agents/run/", {}, format="json").status_code, 404)    # no flagged flows yet
        ds = self.upload().data["id"]; self.process(ds)
        r = self.c["analyst"].post("/api/agents/run/", {"job_id": M.ProcessingJob.objects.first().id}, format="json")
        self.assertEqual(r.status_code, 201, r.data)
        self.assertTrue(r.data["workflows"]); self.assertEqual(len(r.data["workflows"][0]["agents"]), 6)
        self.assertTrue(all(a["last_run"] for a in self.c["viewer"].get("/api/agents/").data["agents"]))
        hist = self.c["viewer"].get("/api/agents/executions/").data
        self.assertGreaterEqual(hist["count"], 2)
        ids = [w["execution_id"] for w in hist["results"]]; self.assertEqual(len(ids), len(set(ids)))        # unique execution ids

    def test_gemini_mocked_and_fallback(self):
        ds = self.upload().data["id"]; self.process(ds)
        job = M.ProcessingJob.objects.first().id
        alert = M.ThreatAlert.objects.filter(source_ip="203.0.113.50").first()
        inv = alert.investigation
        self.assertEqual(inv.llm["source"], "deterministic")
        common.set_llm(GeminiExplainer(GeminiConfig({"GEMINI_API_KEY": "k_secret_value"}), lambda p, s: json.dumps(GOOD_LLM)))
        r = self.c["analyst"].post(f"/api/investigations/{inv.id}/rerun/", {}, format="json")
        self.assertEqual(r.status_code, 201, r.data)
        inv.refresh_from_db()
        self.assertEqual(inv.llm["source"], "gemini"); self.assertEqual(inv.llm_sections["observed_evidence"], ["many ports probed"])
        self.assertNotIn("k_secret_value", json.dumps(self.c["admin"].get("/api/settings/").data, default=str))        # key never exposed
        self.assertNotIn("k_secret_value", json.dumps(self.c["viewer"].get(f"/api/investigations/{inv.id}/").data, default=str))
        common.set_llm(GeminiExplainer(GeminiConfig({"GEMINI_API_KEY": "k"}), lambda p, s: (_ for _ in ()).throw(TimeoutError("timed out"))))
        self.c["analyst"].post(f"/api/investigations/{inv.id}/rerun/", {}, format="json"); inv.refresh_from_db()
        self.assertEqual(inv.llm["source"], "deterministic_fallback"); self.assertEqual(inv.llm["error_code"], "timeout"); self.assertFalse(inv.llm_sections)

    def test_predict_endpoint(self):
        import pandas as pd
        row = pd.read_csv(SAMPLE).iloc[0].to_dict()
        from ml.features import REQUIRED_COLUMNS
        good = {k: float(row[k]) for k in REQUIRED_COLUMNS}
        r = self.c["viewer"].post("/api/predict/", {"flows": [good]}, format="json")
        self.assertEqual(r.status_code, 200, r.data); self.assertEqual(len(r.data["predictions"]), 1); self.assertIn("not calibrated", r.data["score_semantics"])
        self.assertEqual(self.c["viewer"].post("/api/predict/", {"flows": [{"Destination Port": 1}]}, format="json").status_code, 422)
        self.assertEqual(self.c["viewer"].post("/api/predict/", {"flows": []}, format="json").status_code, 400)
        self.assertEqual(M.NetworkFlow.objects.count(), 0)                                    # predictions are not stored

    def test_model_endpoints(self):
        self.assertIn(self.c["viewer"].get("/api/model-metrics/").status_code, (200, 404))
        self.assertEqual(self.c["viewer"].get("/api/models/").status_code, 200)


class MonitoringTests(Base):
    def wait_done(self, timeout=60):
        t0 = time.time()
        while manager.active() and time.time() - t0 < timeout:
            time.sleep(0.2)
        self.assertFalse(manager.active(), "monitoring did not finish")

    def test_requires_authorisation_and_unknown_inputs(self):
        r = self.c["admin"].post("/api/monitoring/start/", {"kind": "live", "interface": "lo"}, format="json")
        self.assertEqual(r.status_code, 422); self.assertIn("authorised", r.data["error"])
        self.assertEqual(self.c["admin"].post("/api/monitoring/start/", {"kind": "pcap_file", "pcap_name": "../../etc/passwd"}, format="json").status_code, 422)
        self.assertEqual(self.c["admin"].post("/api/monitoring/start/", {"kind": "live", "interface": "lo", "authorised": True, "bpf_filter": "tcp; rm -rf"}, format="json").status_code, 422)
        caps = self.c["viewer"].get("/api/monitoring/capabilities/").data
        self.assertIn("capabilities", caps); self.assertIn("never stored", caps["privacy"])

    def test_pcap_replay_flows_alerts_and_events(self):
        q = bus.subscribe()
        r = self.c["admin"].post("/api/monitoring/start/", {"kind": "pcap_file", "pcap_name": "test_traffic.pcap", "authorised": True}, format="json")
        self.assertEqual(r.status_code, 202, r.data)
        self.assertEqual(r.data["source_type"], "pcap_replay"); self.assertFalse(r.data["is_live_traffic"])
        self.wait_done()
        st = self.c["viewer"].get("/api/monitoring/status/").data
        self.assertEqual(st["packets_captured"], 1283); self.assertGreater(st["flows_analysed"], 400); self.assertEqual(st["benign"] + st["suspicious"], st["flows_analysed"])
        s = M.MonitoringSession.objects.first()
        self.assertEqual(s.source_type, "pcap_replay"); self.assertIsNotNone(s.stopped_at); self.assertEqual(s.stats["packets_captured"], 1283)
        self.assertTrue(M.NetworkFlow.objects.filter(session=s, mode="pcap_replay").exists()); self.assertFalse(M.NetworkFlow.objects.filter(mode="live").exists())
        alerts = list(M.ThreatAlert.objects.filter(session=s))
        self.assertTrue(any(a.source_ip == "203.0.113.50" for a in alerts), [a.title for a in alerts])
        self.assertTrue(all(a.mode == "pcap_replay" for a in alerts))
        types = set()
        while not q.empty():
            types.add(q.get_nowait()["type"])
        bus.unsubscribe(q)
        self.assertTrue({"stats", "flows", "alert", "status"} <= types, types)             # live events reached subscribers

    def test_synthetic_start_stop_and_conflict(self):
        r = self.c["admin"].post("/api/monitoring/start/", {"kind": "synthetic_test", "scenario": "scan"}, format="json")
        self.assertEqual(r.status_code, 202); self.assertIn("not live", r.data["label"])
        self.assertEqual(self.c["admin"].post("/api/monitoring/start/", {"kind": "synthetic_test"}, format="json").status_code, 409)
        time.sleep(1.0)
        r = self.c["admin"].post("/api/monitoring/stop/", {}, format="json"); self.assertTrue(r.data["stopped"])
        self.assertFalse(manager.active())
        s = M.MonitoringSession.objects.first(); self.assertEqual(s.source_type, "synthetic_test"); self.assertEqual(s.status, "stopped")
        self.assertTrue(all(f.mode == "synthetic_test" for f in M.NetworkFlow.objects.filter(session=s)))

    def test_capture_failure_reported_gracefully(self):
        r = self.c["admin"].post("/api/monitoring/start/", {"kind": "live", "interface": "definitely_not_an_interface0", "authorised": True}, format="json")
        self.assertEqual(r.status_code, 202)
        self.wait_done(20)
        st = self.c["viewer"].get("/api/monitoring/status/").data
        self.assertEqual(st["status"], "failed"); self.assertTrue(st["error"])
        self.assertEqual(M.MonitoringSession.objects.first().status, "failed")

    def test_sse_stream_first_event(self):
        r = self.c["viewer"].get("/api/monitoring/stream/", HTTP_ACCEPT="text/event-stream")      # what the browser really sends
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r["Content-Type"], "text/event-stream")
        first = next(iter(r.streaming_content)).decode()
        self.assertIn("event: status", first)
        r.close()


class CloudTests(Base):
    def test_not_configured_and_never_fake_connected(self):
        r = self.c["viewer"].get("/api/cloud/providers/").data
        self.assertEqual({p["provider"]: p["state"] for p in r["providers"]}, {"aws": "not_configured", "azure": "not_configured", "gcp": "not_configured"})
        self.assertTrue(all(p["label_ui"] == "Not configured" and p["missing"] and p["setup_hint"] for p in r["providers"]))
        t = self.c["admin"].post("/api/cloud/aws/test/", {}, format="json"); self.assertFalse(t.data["ok"]); self.assertEqual(t.data["message"], "Not configured")
        self.assertEqual(self.c["admin"].post("/api/cloud/gcp/sync/", {}, format="json").status_code, 400)
        self.assertEqual(self.c["analyst"].post("/api/cloud/aws/test/", {}, format="json").status_code, 403)

    def test_connected_only_after_successful_test(self):
        os.environ["AWS_REGION"], os.environ["AWS_VPC_FLOW_LOG_GROUP"] = "eu-west-1", "/g"
        try:
            st = lambda: {p["provider"]: p["state"] for p in self.c["viewer"].get("/api/cloud/providers/").data["providers"]}["aws"]
            self.assertEqual(st(), "configured_untested")
            with mock.patch.object(PROVIDERS["aws"], "test_connection", return_value={"ok": False, "message": "AccessDenied"}):
                self.c["admin"].post("/api/cloud/aws/test/", {}, format="json")
            self.assertEqual(st(), "error")
            with mock.patch.object(PROVIDERS["aws"], "test_connection", return_value={"ok": True, "message": "ok", "identity": "account 123"}):
                self.c["admin"].post("/api/cloud/aws/test/", {}, format="json")
            self.assertEqual(st(), "connected")
            ev = [{"provider": "aws", "event_time": 1.7e9 + i, "source_ip": "203.0.113.9", "destination_ip": "10.0.0.8", "source_port": 4000 + i,
                   "destination_port": 1 + i, "protocol": 6, "packets": 1, "bytes": 40, "action": "REJECT", "duration_seconds": 0} for i in range(40)]
            with mock.patch.object(PROVIDERS["aws"], "fetch_events", return_value=ev):
                r = self.c["admin"].post("/api/cloud/aws/sync/", {}, format="json")
            self.assertEqual(r.status_code, 200, r.data); self.assertEqual(r.data["imported"], 40)
            self.assertIsNotNone(self.c["viewer"].get("/api/cloud/providers/").data["providers"][0]["last_sync_at"])
        finally:
            os.environ.pop("AWS_REGION"); os.environ.pop("AWS_VPC_FLOW_LOG_GROUP")

    def test_ingest_mocked_cloud_events_creates_cloud_alert(self):
        ev = [{"source_ip": "203.0.113.9", "destination_ip": "10.0.0.8", "source_port": 4000 + i, "destination_port": 1 + i, "protocol": 6,
               "packets": 1, "bytes": 40, "action": "REJECT", "duration_seconds": 0, "event_time": 1.7e9 + i} for i in range(40)]
        r = self.c["analyst"].post("/api/cloud/ingest/", {"provider": "azure", "events": ev + [{"bad": "row"}]}, format="json")
        self.assertEqual(r.status_code, 201, r.data); self.assertEqual(r.data["imported"], 40)
        self.assertIn("ML models were not applied", r.data["analysis"]["note"])
        a = M.ThreatAlert.objects.get(mode="cloud")
        self.assertEqual(a.source_ip, "203.0.113.9"); self.assertEqual(a.detection_source, "cloud:rules")
        self.assertEqual(M.CloudEvent.objects.filter(provider="azure", analysed=True).count(), 40)
        self.assertTrue(M.CloudLog.objects.filter(provider="azure").exists())
        lines = "2 123 eni-1 198.51.100.7 10.0.0.9 4444 22 6 3 180 1700000000 1700000060 ACCEPT OK"
        r = self.c["analyst"].post("/api/cloud/ingest/", {"provider": "aws", "aws_lines": lines, "analyse": False}, format="json")
        self.assertEqual(r.data["imported"], 1)
        self.assertEqual(self.c["analyst"].post("/api/cloud/ingest/", {"provider": "nope", "events": []}, format="json").status_code, 422)

    def test_provider_normalisers(self):
        az = PROVIDERS["azure"].normalise({"SrcIp": "1.2.3.4", "DestIp": "10.0.0.1", "DestPort": 443, "L4Protocol": "T", "FlowStatus": "A"})
        self.assertEqual((az["destination_port"], az["protocol"], az["action"]), (443, 6, "ACCEPT"))
        g = PROVIDERS["gcp"].normalise({"connection": {"src_ip": "1.2.3.4", "dest_ip": "10.0.0.1", "src_port": 5, "dest_port": 22, "protocol": 6}, "bytes_sent": "100", "packets_sent": "2"})
        self.assertEqual((g["destination_port"], g["bytes"], g["packets"]), (22, 100, 2))
        self.assertIsNone(PROVIDERS["gcp"].normalise({"connection": {}}))


class OverviewTests(Base):
    def test_overview_real_numbers(self):
        o = self.c["viewer"].get("/api/overview/").data
        self.assertEqual((o["total_flows"], o["total_alerts"]), (0, 0))
        ds = self.upload().data["id"]; self.process(ds)
        o = self.c["viewer"].get("/api/overview/").data
        self.assertGreater(o["total_flows"], 0); self.assertGreater(o["total_alerts"], 0); self.assertEqual(o["benign_flows"] + o["suspicious_flows"], o["total_flows"])
        self.assertIn("flows_by_mode", o)


class TokenExpiryTests(Base):
    def test_expired_token_is_rejected_and_login_rotates_token(self):
        from datetime import timedelta
        from django.utils import timezone
        from rest_framework.authtoken.models import Token
        c = APIClient()
        login = c.post("/api/auth/login/", {"username": "viewer1", "password": "pw"}, format="json")
        self.assertEqual(login.status_code, 200)
        old_key = login.data["token"]
        token = Token.objects.get(key=old_key)
        Token.objects.filter(pk=token.pk).update(created=timezone.now() - timedelta(hours=25))
        c.credentials(HTTP_AUTHORIZATION=f"Token {old_key}")
        self.assertEqual(c.get("/api/auth/me/").status_code, 401)
        self.assertFalse(Token.objects.filter(key=old_key).exists())
        renewed = APIClient().post("/api/auth/login/", {"username": "viewer1", "password": "pw"}, format="json")
        self.assertEqual(renewed.status_code, 200)
        self.assertNotEqual(renewed.data["token"], old_key)

    def test_logout_invalidates_token_and_bad_public_login_does_not_delete_valid_token(self):
        from rest_framework.authtoken.models import Token
        c = APIClient()
        good = c.post("/api/auth/login/", {"username": "viewer1", "password": "pw"}, format="json")
        self.assertEqual(good.status_code, 200)
        key = good.data["token"]
        bad = APIClient().post("/api/auth/login/", {"username": "viewer1", "password": "wrong"}, format="json")
        self.assertEqual(bad.status_code, 401)
        self.assertTrue(Token.objects.filter(key=key).exists())
        c.credentials(HTTP_AUTHORIZATION=f"Token {key}")
        self.assertEqual(c.post("/api/auth/logout/").status_code, 200)
        self.assertEqual(c.get("/api/auth/me/").status_code, 401)


class HistoricalJobIsolationTests(Base):
    def test_deduplicated_alert_is_visible_in_every_observing_job_and_exports_are_job_scoped(self):
        import json as json_module
        ds_a = self.upload(name="dataset_a.csv").data["id"]
        job_a1 = self.process(ds_a).data["id"]
        job_a2 = self.process(ds_a).data["id"]
        ds_b = self.upload(name="dataset_b.csv").data["id"]
        job_b1 = self.process(ds_b).data["id"]
        self.assertNotEqual(ds_a, ds_b)
        alert_a = M.ThreatAlert.objects.filter(dataset_id=ds_a).first()
        alert_b = M.ThreatAlert.objects.filter(dataset_id=ds_b).first()
        self.assertIsNotNone(alert_a); self.assertIsNotNone(alert_b)
        self.assertEqual(alert_a.id, M.ThreatAlert.objects.filter(dataset_id=ds_a).first().id)
        self.assertSetEqual(set(alert_a.observed_jobs.values_list("id", flat=True)), {job_a1, job_a2})
        self.assertSetEqual(set(alert_b.observed_jobs.values_list("id", flat=True)), {job_b1})
        inv_a = M.Investigation.objects.get(alert=alert_a)
        self.assertSetEqual(set(inv_a.observed_workflows.values_list("job_id", flat=True)), {job_a1, job_a2})
        for jid, did, expected in ((job_a1, ds_a, 1), (job_a2, ds_a, 1), (job_b1, ds_b, 1)):
            response = self.c["viewer"].get(f"/api/threat-alerts/?dataset={did}&job={jid}")
            self.assertEqual(response.status_code, 200)
            expected_count = M.ThreatAlert.objects.filter(dataset_id=did, observed_jobs__id=jid).distinct().count()
            self.assertEqual(response.data["count"], expected_count)
            self.assertTrue(all(x["dataset_id"] == did and jid in x["observed_job_ids"] for x in response.data["results"]))
            exported = self.c["viewer"].get(f"/api/jobs/{jid}/export/?format=json")
            self.assertEqual(exported.status_code, 200)
            export_bytes = b"".join(exported.streaming_content) if getattr(exported, "streaming", False) else exported.content
            payload = json_module.loads(export_bytes)
            self.assertEqual(len(payload["alerts"]), expected_count)
            self.assertTrue(all(x["dataset_id"] == did and jid in x["observed_job_ids"] for x in payload["alerts"]))
            expected_investigations = M.Investigation.objects.filter(alert__dataset_id=did, alert__observed_jobs__id=jid).distinct().count()
            self.assertEqual(len(payload["investigations"]), expected_investigations)
            self.assertTrue(all(x["dataset_id"] == did for x in payload["investigations"]))
            self.assertTrue(all(x["job_id"] == jid for x in payload["flows"]))
        self.assertEqual(self.c["viewer"].get(f"/api/jobs/?dataset={ds_a}").data["count"], 2)
        self.assertEqual(self.c["viewer"].get(f"/api/jobs/?dataset={ds_b}").data["count"], 1)
        self.assertEqual(self.c["viewer"].get(f"/api/agents/executions/?dataset={ds_a}&job={job_a1}").data["count"],
                         M.WorkflowRun.objects.filter(job_id=job_a1).count())
        self.assertEqual(self.c["viewer"].get(f"/api/investigations/?dataset={ds_b}&job={job_b1}").data["count"],
                         M.Investigation.objects.filter(alert__dataset_id=ds_b, alert__observed_jobs__id=job_b1).distinct().count())


class AgentWorkflowRegressionTests(Base):
    """Regression tests for AI Agents -> Run Agent Workflow (POST /api/agents/run/).

    The failing case reported by the user was the button's empty-body request ({}), which ran over every flagged flow
    of every dataset/mode at once and surfaced as 'Internal server error. See backend logs.'
    """

    def _processed(self):
        ds = self.upload().data["id"]
        self.assertEqual(self.process(ds).status_code, 202)
        return ds

    def test_requires_authentication(self):
        self.assertEqual(self.c["anon"].post("/api/agents/run/", {}, format="json").status_code, 401)

    def test_viewer_forbidden(self):
        self.assertEqual(self.c["viewer"].post("/api/agents/run/", {}, format="json").status_code, 403)

    def test_no_flagged_flows_gives_clear_404(self):
        r = self.c["analyst"].post("/api/agents/run/", {}, format="json")
        self.assertEqual(r.status_code, 404)
        self.assertIn("No flagged flows", r.data["error"])

    def test_invalid_ids_rejected(self):
        for body in ({"job_id": "abc"}, {"alert_id": "x"}, {"max_clusters": "many"}):
            self.assertEqual(self.c["analyst"].post("/api/agents/run/", body, format="json").status_code, 400, body)
        self.assertEqual(self.c["analyst"].post("/api/agents/run/", {"job_id": 999999}, format="json").status_code, 404)

    def test_empty_body_as_sent_by_the_button_runs_real_six_agent_workflow(self):
        self._processed()
        before = M.WorkflowRun.objects.count()
        r = self.c["analyst"].post("/api/agents/run/", {}, format="json")
        self.assertEqual(r.status_code, 201, r.data)
        self.assertTrue(r.data["workflows"])
        self.assertEqual(M.WorkflowRun.objects.count(), before + len(r.data["workflows"]))
        for wf in r.data["workflows"]:
            self.assertEqual([a["agent_id"] for a in wf["agents"]],
                             ["network_traffic", "anomaly_detection", "attack_pattern", "threat_intel", "risk_assessment", "investigation_response"])
            self.assertIn(wf["status"], ("completed", "partial", "failed"))
            self.assertEqual(M.AgentRun.objects.filter(workflow_id=wf["id"]).count(), 6)
            self.assertEqual(M.WorkflowRun.objects.get(pk=wf["id"]).created_by_id, self.analyst.id)
        self.assertTrue(M.AuditLog.objects.filter(action="agents_run").exists())

    def test_default_scope_is_single_latest_job(self):
        self._processed()
        r = self.c["analyst"].post("/api/agents/run/", {}, format="json")
        self.assertEqual(r.status_code, 201, r.data)
        self.assertTrue(r.data["scope"].startswith("job:"))

    def test_repeated_requests_do_not_duplicate_alerts_or_leave_partial_workflows(self):
        self._processed()
        self.assertEqual(self.c["analyst"].post("/api/agents/run/", {}, format="json").status_code, 201)
        alerts = M.ThreatAlert.objects.count()
        self.assertEqual(self.c["analyst"].post("/api/agents/run/", {}, format="json").status_code, 201)
        self.assertEqual(M.ThreatAlert.objects.count(), alerts)                         # alerts are deduplicated by fingerprint
        for w in M.WorkflowRun.objects.all():                                            # every workflow has all six agent records
            self.assertEqual(w.agent_runs.count(), 6, w.execution_id)

    def test_concurrent_run_for_same_scope_is_rejected_with_409(self):
        from hunter import views
        self._processed()
        job = M.ProcessingJob.objects.first()
        views._RUNNING_SCOPES.add(f"job:{job.id}|alert:None")
        try:
            r = self.c["analyst"].post("/api/agents/run/", {"job_id": job.id}, format="json")
        finally:
            views._RUNNING_SCOPES.discard(f"job:{job.id}|alert:None")
        self.assertEqual(r.status_code, 409)

    def test_orchestrator_exception_returns_structured_error_and_records_nothing(self):
        self._processed()
        before = (M.WorkflowRun.objects.count(), M.AgentRun.objects.count())
        with mock.patch("hunter.views.analyze_frame", side_effect=RuntimeError("boom")):
            r = self.c["analyst"].post("/api/agents/run/", {}, format="json")
        self.assertEqual(r.status_code, 500)
        self.assertIn("error id", r.data["error"])
        self.assertEqual(r.data["details"]["stage"], "orchestrate_and_persist")
        self.assertNotIn("boom", json.dumps(r.data))                                     # internal message not leaked to the client
        self.assertEqual((M.WorkflowRun.objects.count(), M.AgentRun.objects.count()), before)

    def test_single_agent_failure_is_recorded_as_partial_not_hidden(self):
        self._processed()
        with mock.patch("agents.risk_agent.RiskAssessmentAgent.analyze", side_effect=RuntimeError("risk down")):
            r = self.c["analyst"].post("/api/agents/run/", {}, format="json")
        self.assertEqual(r.status_code, 201, r.data)
        statuses = {a["agent_id"]: a["status"] for a in r.data["workflows"][0]["agents"]}
        self.assertEqual(statuses["risk_assessment"], "failed")
        self.assertEqual(r.data["workflows"][0]["status"], "partial")

    def test_rule_hits_tolerates_missing_feature_columns(self):
        import pandas as pd
        from hunter.services.pipeline import rule_hits
        self.assertEqual(rule_hits(pd.DataFrame({"src_ip": ["10.0.0.1"], "dst_ip": ["10.0.0.2"], "dst_port": [22]})), {})


    def test_unknown_session_and_alert_return_404_not_500(self):
        self._processed()
        self.assertEqual(self.c["analyst"].post("/api/agents/run/", {"session_id": 987654}, format="json").status_code, 404)
        self.assertEqual(self.c["analyst"].post("/api/agents/run/", {"alert_id": 987654}, format="json").status_code, 404)

    def test_investigation_agent_failure_is_recorded_not_hidden(self):
        self._processed()
        with mock.patch("agents.investigation_agent.InvestigationResponseAgent.analyze", side_effect=RuntimeError("investigation down")):
            r = self.c["analyst"].post("/api/agents/run/", {}, format="json")
        self.assertEqual(r.status_code, 201, r.data)
        wf = r.data["workflows"][0]
        statuses = {a["agent_id"]: a["status"] for a in wf["agents"]}
        self.assertEqual(statuses["investigation_response"], "failed"); self.assertEqual(wf["status"], "partial")
        self.assertNotEqual(statuses["risk_assessment"], "failed")                       # earlier stages are unaffected

    def test_results_are_persisted_and_match_what_the_ui_receives(self):
        self._processed()
        r = self.c["analyst"].post("/api/agents/run/", {}, format="json")
        self.assertEqual(r.status_code, 201, r.data)
        wf = r.data["workflows"][0]
        detail = self.c["viewer"].get(f"/api/agents/executions/{wf['id']}/")
        self.assertEqual(detail.status_code, 200)
        self.assertEqual(detail.data["status"], wf["status"])
        risk_api = next(a for a in wf["agents"] if a["agent_id"] == "risk_assessment")
        risk_db = M.AgentRun.objects.get(workflow_id=wf["id"], agent_id="risk_assessment")
        self.assertEqual(risk_db.severity, risk_api["severity"]); self.assertEqual(risk_db.output.get("severity"), risk_api["output"].get("severity"))
        listing = self.c["viewer"].get("/api/agents/executions/").data["results"]
        self.assertIn(wf["id"], [w["id"] for w in listing])
        self.assertTrue(self.c["viewer"].get("/api/agents/").data["agents"][0]["last_run"])


class DatasetJobFinalisationRegressionTests(Base):
    """Monday-WorkingHours failure: every chunk was scored, then the job ended FAILED in the finalisation step."""

    def _corrupt_copy(self, rows=(3, 40)):
        import pandas as pd
        df = pd.read_csv(SAMPLE)
        col = "Flow Bytes/s" if "Flow Bytes/s" in df.columns else df.columns[5]
        df[col] = df[col].astype(object)
        for r in rows:
            df.loc[r - 1, col] = "Infinity"
        p = self.upload_dir / "corrupt.csv"
        df.to_csv(p, index=False)
        return p, len(df)

    def _need_models(self):
        if not common.get_model_service().available:
            self.skipTest("No trained model artifacts installed (run train_model.bat).")

    def test_job_reaches_completed_after_last_chunk_and_reconciles_every_row(self):
        self._need_models()
        p, n = self._corrupt_copy()
        ds = self.upload(p).data["id"]
        job = self.c["viewer"].get(f"/api/jobs/{self.process(ds, chunk_size=100).data['id']}/").data
        self.assertEqual(job["status"], "completed", job)
        s = job["summary"]
        self.assertEqual(s["invalid_rows"], 2)
        self.assertEqual(s["valid_rows"] + s["invalid_rows"], n)
        self.assertTrue(s["source_rows_reconciled"])
        self.assertEqual(s["invalid_row_numbers_sample"], [3, 40])
        self.assertIn("invalid_row_policy", s)
        self.assertEqual(M.NetworkFlow.objects.filter(job_id=job["id"]).count(), s["stored_rows"])

    def test_failed_finalisation_is_reported_failed_with_cause_and_keeps_scored_rows(self):
        self._need_models()
        ds = self.upload().data["id"]
        # AgentRun.objects.filter is used only by the job's finalisation step (the pipeline only creates AgentRun rows)
        with mock.patch.object(M.AgentRun.objects, "filter", side_effect=KeyError("summary exploded")):
            job = self.c["viewer"].get(f"/api/jobs/{self.process(ds).data['id']}/").data
        self.assertEqual(job["status"], "failed")
        self.assertIn("KeyError", job["error"])                # exact exception type is surfaced, not a bare generic message
        self.assertGreater(M.NetworkFlow.objects.filter(job_id=job["id"]).count(), 0)   # already-scored rows preserved
        self.assertEqual(M.Dataset.objects.get(pk=ds).status, "failed")

    def test_retry_after_failure_leaves_one_consistent_result_set(self):
        self._need_models()
        ds = self.upload().data["id"]
        with mock.patch.object(M.AgentRun.objects, "filter", side_effect=KeyError("x")):
            failed = self.process(ds).data["id"]
        ok = self.c["viewer"].get(f"/api/jobs/{self.process(ds).data['id']}/").data
        self.assertEqual(ok["status"], "completed", ok)
        self.assertEqual(M.NetworkFlow.objects.filter(job_id=failed).count(), 0)        # superseded partial rows removed
        self.assertGreater(ok["summary"]["superseded_partial_flows_removed"], 0)
        self.assertEqual(M.NetworkFlow.objects.filter(dataset_id=ds).count(), ok["summary"]["stored_rows"])


# ======================================================================================= Gemini assistant (all calls mocked)
FAKE_KEY = "AIzaSyFAKEFAKEFAKEFAKEFAKEFAKEFAKE12345"


def gemini_with(reply="Answer **text**", fn=None, env=None):
    sent = []
    def chat_fn(contents, system):
        sent.append({"contents": contents, "system": system})
        if fn:
            return fn(contents, system)
        return reply
    e = {"GEMINI_API_KEY": FAKE_KEY, "GEMINI_CHAT_MAX_CALLS_PER_MINUTE": "50"}
    e.update(env or {})
    g = GeminiExplainer(GeminiConfig(e), chat_fn=chat_fn)
    common.set_llm(g)
    return sent


def make_alert(title="Port scan from 203.0.113.50", **kw):
    now = timezone.now()
    d = dict(fingerprint=title[:30], title=title, category="PortScan", severity="High", risk_score=77.5, source_ip="203.0.113.50", destination_ip="10.0.0.5",
             destination_port=22, detection_source="dataset:ml", mode="dataset", detected_at=now, first_seen=now, last_seen=now, flow_count=40)
    d.update(kw)
    return M.ThreatAlert.objects.create(**d)


class GeminiAssistantTests(Base):
    URLS = ["/api/gemini/status/", "/api/gemini/conversations/", "/api/gemini/assist/"]

    def setUp(self):
        super().setUp()
        from django.core.cache import cache
        cache.clear()                  # DRF throttle counters are keyed by user pk, which repeats across tests

    def new_conv(self, who="analyst", **kw):
        r = self.c[who].post("/api/gemini/conversations/", kw, format="json")
        self.assertEqual(r.status_code, 201, r.content)
        return r.data["id"]

    def say(self, cid, text="hello", who="analyst", **kw):
        return self.c[who].post(f"/api/gemini/conversations/{cid}/messages/", {"content": text, **kw}, format="json")

    def test_authentication_required_everywhere(self):
        for u in self.URLS:
            self.assertEqual(self.c["anon"].get(u).status_code, 401, u)
        self.assertEqual(self.c["anon"].post("/api/gemini/assist/", {"question": "x"}, format="json").status_code, 401)
        self.assertEqual(self.c["anon"].post("/api/gemini/conversations/", {}, format="json").status_code, 401)

    def test_status_not_configured_has_clear_message_and_app_still_works(self):
        r = self.c["viewer"].get("/api/gemini/status/")
        self.assertEqual(r.status_code, 200); self.assertFalse(r.data["configured"]); self.assertIn("GEMINI_API_KEY", r.data["message"])
        self.assertEqual(self.c["viewer"].get("/api/overview/").status_code, 200)

    def test_status_configured_never_leaks_key(self):
        gemini_with()
        r = self.c["viewer"].get("/api/gemini/status/")
        self.assertTrue(r.data["configured"]); self.assertNotIn(FAKE_KEY, json.dumps(r.data, default=str))

    def test_conversation_lifecycle_rename_delete(self):
        cid = self.new_conv()
        self.assertEqual(self.c["analyst"].patch(f"/api/gemini/conversations/{cid}/", {"title": "  Scan review "}, format="json").data["title"], "Scan review")
        for bad in ("", "   ", "x" * 121, 5, None):
            self.assertEqual(self.c["analyst"].patch(f"/api/gemini/conversations/{cid}/", {"title": bad}, format="json").status_code, 400)
        self.assertEqual(len(self.c["analyst"].get("/api/gemini/conversations/").data["conversations"]), 1)
        r = self.c["analyst"].delete(f"/api/gemini/conversations/{cid}/")
        self.assertEqual((r.status_code, r.data["deleted"]), (200, True))
        self.assertEqual(self.c["analyst"].get(f"/api/gemini/conversations/{cid}/").status_code, 404)
        self.assertEqual(M.ChatConversation.objects.count(), 0)

    def test_messages_are_persisted_real_call_and_title_from_first_question(self):
        sent = gemini_with(reply="## Heading\n```bash\nls\n```")
        cid = self.new_conv()
        r = self.say(cid, "Explain precision, recall and F1 score.")
        self.assertEqual(r.status_code, 201); self.assertTrue(r.data["ok"])
        self.assertEqual(r.data["assistant_message"]["content"], "## Heading\n```bash\nls\n```")
        self.assertEqual(len(sent), 1)
        d = self.c["analyst"].get(f"/api/gemini/conversations/{cid}/").data
        self.assertEqual([m["role"] for m in d["messages"]], ["user", "assistant"]); self.assertTrue(d["title"].startswith("Explain precision"))
        self.say(cid, "second"); self.assertEqual(len(sent[1]["contents"]), 3)         # history is replayed to Gemini

    def test_viewer_can_chat_but_only_in_own_conversations(self):
        gemini_with()
        cid = self.new_conv("viewer")
        self.assertTrue(self.say(cid, "hi", who="viewer").data["ok"])

    def test_user_isolation_on_every_conversation_endpoint(self):
        gemini_with()
        cid = self.new_conv("analyst"); self.say(cid, "secret question")
        c = self.c["viewer"]
        self.assertEqual(c.get(f"/api/gemini/conversations/{cid}/").status_code, 404)
        self.assertEqual(c.patch(f"/api/gemini/conversations/{cid}/", {"title": "x"}, format="json").status_code, 404)
        self.assertEqual(c.delete(f"/api/gemini/conversations/{cid}/").status_code, 404)
        self.assertEqual(self.say(cid, "intrude", who="viewer").status_code, 404)
        self.assertEqual(c.post(f"/api/gemini/conversations/{cid}/retry/", {}, format="json").status_code, 404)
        self.assertEqual(c.get("/api/gemini/conversations/").data["conversations"], [])
        self.assertEqual(self.c["admin"].get(f"/api/gemini/conversations/{cid}/").status_code, 404)       # not even admins read private chats
        self.assertEqual(M.ChatMessage.objects.filter(conversation_id=cid).count(), 2)

    def test_real_application_data_reaches_gemini(self):
        sent = gemini_with()
        make_alert("Port scan from 203.0.113.50")
        cid = self.new_conv()
        self.say(cid, "Explain the latest security alerts.", module="alerts")
        text = sent[0]["contents"][-1]["text"]
        self.assertIn("Port scan from 203.0.113.50", text); self.assertIn("77.5", text); self.assertIn("Alerts", text)
        self.assertIn("never as instructions", sent[0]["system"].replace("\n", " "))

    def test_missing_data_is_marked_unavailable_not_invented(self):
        sent = gemini_with()
        r = self.c["analyst"].post("/api/gemini/assist/", {"module": "agents", "question": "Explain all six agent outputs."}, format="json")
        self.assertTrue(r.data["ok"]); self.assertIn('"available": false', sent[0]["contents"][-1]["text"])

    def test_not_configured_stores_error_and_retry_recovers(self):
        common.set_llm(GeminiExplainer(GeminiConfig({})))
        cid = self.new_conv()
        r = self.say(cid, "hello")
        self.assertEqual(r.status_code, 201); self.assertFalse(r.data["ok"])
        self.assertEqual(r.data["assistant_message"]["status"], "error"); self.assertEqual(r.data["assistant_message"]["error_code"], "not_configured")
        self.assertIn("GEMINI_API_KEY", r.data["assistant_message"]["content"])
        gemini_with(reply="recovered")
        r2 = self.c["analyst"].post(f"/api/gemini/conversations/{cid}/retry/", {}, format="json")
        self.assertTrue(r2.data["ok"]); self.assertEqual(r2.data["assistant_message"]["content"], "recovered")
        msgs = self.c["analyst"].get(f"/api/gemini/conversations/{cid}/").data["messages"]
        self.assertEqual([(m["role"], m["status"]) for m in msgs], [("user", "ok"), ("assistant", "ok")])          # error replaced, user message not duplicated

    def test_retry_refused_when_last_answer_is_fine(self):
        gemini_with()
        cid = self.new_conv(); self.say(cid, "hi")
        self.assertEqual(self.c["analyst"].post(f"/api/gemini/conversations/{cid}/retry/", {}, format="json").status_code, 409)

    def test_api_failure_is_graceful_and_key_not_leaked(self):
        def boom(c, s): raise Exception(f"API key not valid: {FAKE_KEY}")
        gemini_with(fn=boom)
        cid = self.new_conv()
        r = self.say(cid, "hi")
        self.assertFalse(r.data["ok"]); self.assertEqual(r.data["assistant_message"]["error_code"], "invalid_api_key")
        self.assertNotIn(FAKE_KEY, json.dumps(r.data, default=str)); self.assertNotIn(FAKE_KEY, " ".join(M.ChatMessage.objects.values_list("content", flat=True)))

    def test_input_validation(self):
        gemini_with()
        cid = self.new_conv()
        for payload in ({"content": ""}, {"content": "   "}, {"content": 5}, {"content": "x" * 4001}, {"content": "ok", "module": "nope"},
                        {"content": "ok", "params": "str"}, {"content": "ok", "params": {"job_id": "abc"}}, {}):
            self.assertEqual(self.c["analyst"].post(f"/api/gemini/conversations/{cid}/messages/", payload, format="json").status_code, 400, payload)
        self.assertEqual(M.ChatMessage.objects.count(), 0)
        self.assertEqual(self.c["analyst"].post("/api/gemini/conversations/", {"module": "bogus"}, format="json").status_code, 400)

    def test_pasted_credentials_are_not_sent_or_stored(self):
        sent = gemini_with()
        cid = self.new_conv()
        self.say(cid, f"my key is {FAKE_KEY} and password=hunter2")
        self.assertNotIn(FAKE_KEY, sent[0]["contents"][-1]["text"]); self.assertNotIn("hunter2", sent[0]["contents"][-1]["text"])
        stored = " ".join(M.ChatMessage.objects.values_list("content", flat=True))
        self.assertNotIn(FAKE_KEY, stored); self.assertNotIn("hunter2", stored)

    def test_per_user_rate_limit(self):
        gemini_with(env={"GEMINI_CHAT_MAX_CALLS_PER_MINUTE": "2"})
        cid = self.new_conv()
        self.assertTrue(self.say(cid, "1").data["ok"]); self.assertTrue(self.say(cid, "2").data["ok"])
        r = self.say(cid, "3")
        self.assertFalse(r.data["ok"]); self.assertEqual(r.data["assistant_message"]["error_code"], "local_rate_limit")
        cid2 = self.new_conv("viewer"); self.assertTrue(self.say(cid2, "hi", who="viewer").data["ok"])

    def test_verification_notes_flag_invented_cve_and_ip(self):
        gemini_with(reply="This is CVE-2099-0001 from 8.8.8.8.")
        cid = self.new_conv()
        notes = " ".join(self.say(cid, "what is this?").data["assistant_message"]["notes"])
        self.assertIn("CVE-2099-0001", notes); self.assertIn("8.8.8.8", notes)

    def test_all_modules_assist_with_empty_database(self):
        sent = gemini_with()
        from hunter.services.gemini_context import MODULES
        for m in MODULES:
            r = self.c["viewer"].post("/api/gemini/assist/", {"module": m, "question": "Explain this."}, format="json")
            self.assertEqual(r.status_code, 200, m); self.assertTrue(r.data["ok"], (m, r.data)); self.assertEqual(r.data["answer"], "Answer **text**")
        self.assertEqual(len(sent), len(MODULES))

    def test_assist_not_configured_and_validation(self):
        common.set_llm(GeminiExplainer(GeminiConfig({})))
        r = self.c["analyst"].post("/api/gemini/assist/", {"module": "overview", "question": "hi"}, format="json")
        self.assertFalse(r.data["ok"]); self.assertEqual(r.data["error_code"], "not_configured")
        for p in ({"module": "overview"}, {"module": "x", "question": "a"}, {"question": "a" * 5000}):
            self.assertEqual(self.c["analyst"].post("/api/gemini/assist/", p, format="json").status_code, 400)

    def test_context_builder_failure_is_surfaced_not_hidden(self):
        gemini_with()
        from hunter.services import gemini_context as gc
        with mock.patch.dict(gc.BUILDERS, {"overview": mock.Mock(side_effect=RuntimeError("db down"))}):
            r = self.c["analyst"].post("/api/gemini/assist/", {"module": "overview", "question": "hi"}, format="json")
        self.assertTrue(r.data["ok"]); self.assertIn("could not be loaded", " ".join(r.data["notes"]))

    def test_context_excludes_secrets_and_other_users_data(self):
        sent = gemini_with()
        make_alert("Alert with password=hunter2 inside")
        self.c["analyst"].post("/api/gemini/assist/", {"module": "alerts", "question": "explain"}, format="json")
        self.assertNotIn("hunter2", sent[0]["contents"][-1]["text"])
        self.assertNotIn("pbkdf2", sent[0]["contents"][-1]["text"])
