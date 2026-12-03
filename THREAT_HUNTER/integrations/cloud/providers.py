"""Hybrid-cloud provider layer. Each provider: config_status() -> test_connection() -> fetch_events() -> normalise().

HONESTY RULES
  * A provider is "not_configured" unless its environment variables/credentials exist.
  * "connected" is reported only after test_connection() really succeeded (see hunter.services.cloud).
  * Official SDKs are imported lazily (boto3, azure-monitor-query + azure-identity, google-cloud-logging). They are
    optional: without them the provider reports a clear 'sdk_missing' reason instead of pretending.
Normalised event schema (all providers):
  {provider, event_time(epoch s)|None, source_ip, destination_ip, source_port, destination_port, protocol(int),
   packets, bytes, action, duration_seconds, raw_ref{...small, non-secret identifiers}}
"""
import ipaddress
import os
import time
from typing import Dict, List, Optional

PROTO_NAMES = {"TCP": 6, "UDP": 17, "ICMP": 1, "tcp": 6, "udp": 17, "icmp": 1, "T": 6, "U": 17, "I": 1}


def _ip(v):
    try:
        return str(ipaddress.ip_address(str(v).strip()))
    except ValueError:
        return None


def _int(v, default=0):
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return default


def _proto(v):
    if v in PROTO_NAMES:
        return PROTO_NAMES[v]
    return _int(v, None) if v is not None else None


def make_event(provider, **kw) -> Optional[Dict]:
    s, d = _ip(kw.get("source_ip")), _ip(kw.get("destination_ip"))
    if not s or not d:
        return None
    return {"provider": provider, "event_time": kw.get("event_time"), "source_ip": s, "destination_ip": d,
            "source_port": _int(kw.get("source_port"), None), "destination_port": _int(kw.get("destination_port"), 0),
            "protocol": _proto(kw.get("protocol")), "packets": max(0, _int(kw.get("packets"))), "bytes": max(0, _int(kw.get("bytes"))),
            "action": str(kw.get("action", ""))[:12], "duration_seconds": float(kw.get("duration_seconds") or 0.0),
            "raw_ref": kw.get("raw_ref", {})}


class CloudProvider:
    id = "base"
    label = "Base"
    required_env: List[str] = []
    setup_hint = ""

    def missing_env(self):
        return [e for e in self.required_env if not os.environ.get(e, "").strip()]

    def config_status(self) -> Dict:
        miss = self.missing_env()
        return {"provider": self.id, "label": self.label,
                "configured": not miss, "state": "not_configured" if miss else "configured_untested",
                "missing": miss, "setup_hint": self.setup_hint}

    def test_connection(self) -> Dict:
        raise NotImplementedError

    def fetch_events(self, limit=1000) -> List[Dict]:
        raise NotImplementedError


class AwsProvider(CloudProvider):
    id, label = "aws", "AWS (VPC Flow Logs via CloudWatch Logs)"
    required_env = ["AWS_REGION", "AWS_VPC_FLOW_LOG_GROUP"]
    setup_hint = ("Set AWS_REGION and AWS_VPC_FLOW_LOG_GROUP (optionally AWS_VPC_FLOW_LOG_STREAM). Credentials come from the "
                  "standard AWS chain (IAM role, `aws configure`, or AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY env vars). "
                  "IAM needs sts:GetCallerIdentity, logs:FilterLogEvents/GetLogEvents on the log group. `pip install boto3`.")

    def _client(self, svc):
        try:
            import boto3
        except ImportError as e:
            raise RuntimeError("sdk_missing: pip install boto3") from e
        return boto3.client(svc, region_name=os.environ["AWS_REGION"])

    def test_connection(self):
        try:
            ident = self._client("sts").get_caller_identity()
            self._client("logs").describe_log_groups(logGroupNamePrefix=os.environ["AWS_VPC_FLOW_LOG_GROUP"], limit=1)
            return {"ok": True, "identity": f"account {ident.get('Account', '?')}", "message": "STS identity and CloudWatch log group reachable."}
        except Exception as e:
            return {"ok": False, "message": f"{type(e).__name__}: {str(e)[:200]}"}

    def normalise(self, line: str, fields=None):
        from integrations.cloud.aws_vpc_flow_logs import parse_line
        r = parse_line(line, fields)
        if not r or not r.get("usable"):
            return None
        return make_event("aws", event_time=r["start_epoch"], source_ip=r["source_ip"], destination_ip=r["destination_ip"],
                          source_port=r["source_port"], destination_port=r["destination_port"], protocol=r["protocol"],
                          packets=r["packets"], bytes=r["bytes"], action=r["action"], duration_seconds=r["duration_seconds"],
                          raw_ref={"log_group": os.environ.get("AWS_VPC_FLOW_LOG_GROUP", "")})

    def fetch_events(self, limit=1000):
        c = self._client("logs")
        kw = {"logGroupName": os.environ["AWS_VPC_FLOW_LOG_GROUP"], "limit": min(limit, 10000),
              "startTime": int((time.time() - 3600) * 1000)}
        if os.environ.get("AWS_VPC_FLOW_LOG_STREAM"):
            kw["logStreamNames"] = [os.environ["AWS_VPC_FLOW_LOG_STREAM"]]
        out = []
        for e in c.filter_log_events(**kw).get("events", []):
            try:
                ev = self.normalise(e.get("message", ""))
            except ValueError:
                continue
            if ev:
                out.append(ev)
        return out


class AzureProvider(CloudProvider):
    id, label = "azure", "Azure (Log Analytics / NSG flow logs)"
    required_env = ["AZURE_LOG_ANALYTICS_WORKSPACE_ID"]
    setup_hint = ("Set AZURE_LOG_ANALYTICS_WORKSPACE_ID. Authenticate with DefaultAzureCredential: managed identity, `az login`, or "
                  "AZURE_CLIENT_ID/AZURE_TENANT_ID/AZURE_CLIENT_SECRET env vars. Optional AZURE_FLOW_LOG_QUERY (KQL returning "
                  "SrcIP/DestIP/DestPort/L4Protocol/FlowStatus columns). `pip install azure-monitor-query azure-identity`. "
                  "Grant the identity 'Log Analytics Reader'.")
    DEFAULT_KQL = ("NTANetAnalytics | where TimeGenerated > ago(1h) | project TimeGenerated, SrcIp, DestIp, DestPort, L4Protocol, FlowStatus | take {limit}")

    def _client(self):
        try:
            from azure.identity import DefaultAzureCredential
            from azure.monitor.query import LogsQueryClient
        except ImportError as e:
            raise RuntimeError("sdk_missing: pip install azure-monitor-query azure-identity") from e
        return LogsQueryClient(DefaultAzureCredential())

    def test_connection(self):
        try:
            from datetime import timedelta
            r = self._client().query_workspace(os.environ["AZURE_LOG_ANALYTICS_WORKSPACE_ID"], "print ok=1", timespan=timedelta(minutes=5))
            return {"ok": True, "identity": "workspace " + os.environ["AZURE_LOG_ANALYTICS_WORKSPACE_ID"][:8] + "...", "message": "Workspace query succeeded."}
        except Exception as e:
            return {"ok": False, "message": f"{type(e).__name__}: {str(e)[:200]}"}

    def normalise(self, row: Dict):
        g = lambda *ks: next((row[k] for k in ks if k in row and row[k] not in (None, "")), None)
        t = g("TimeGenerated")
        return make_event("azure", event_time=t.timestamp() if hasattr(t, "timestamp") else None,
                          source_ip=g("SrcIp", "SrcIP_s", "SrcIP"), destination_ip=g("DestIp", "DestIP_s", "DestIP"),
                          source_port=g("SrcPort", "SrcPort_d"), destination_port=g("DestPort", "DestPort_d"),
                          protocol=g("L4Protocol", "L4Protocol_s"), packets=g("PacketsSent", "Packets") or 0, bytes=g("BytesSent", "Bytes") or 0,
                          action={"A": "ACCEPT", "D": "REJECT"}.get(str(g("FlowStatus", "FlowStatus_s") or "")[:1], str(g("FlowStatus", "FlowStatus_s") or "")),
                          raw_ref={"table": "log-analytics"})

    def fetch_events(self, limit=1000):
        from datetime import timedelta
        q = os.environ.get("AZURE_FLOW_LOG_QUERY") or self.DEFAULT_KQL.format(limit=min(limit, 10000))
        r = self._client().query_workspace(os.environ["AZURE_LOG_ANALYTICS_WORKSPACE_ID"], q, timespan=timedelta(hours=1))
        out = []
        for table in getattr(r, "tables", []) or []:
            cols = list(table.columns)
            for row in table.rows:
                ev = self.normalise(dict(zip(cols, row)))
                if ev:
                    out.append(ev)
        return out


class GcpProvider(CloudProvider):
    id, label = "gcp", "Google Cloud (VPC Flow Logs via Cloud Logging)"
    required_env = ["GCP_PROJECT_ID"]
    setup_hint = ("Set GCP_PROJECT_ID. Authenticate with Application Default Credentials (`gcloud auth application-default login`, a "
                  "service account via GOOGLE_APPLICATION_CREDENTIALS, or an attached workload identity). Grant 'Logs Viewer'. "
                  "Optional GCP_FLOW_LOG_FILTER. `pip install google-cloud-logging`.")

    def _client(self):
        try:
            from google.cloud import logging as gcl
        except ImportError as e:
            raise RuntimeError("sdk_missing: pip install google-cloud-logging") from e
        return gcl.Client(project=os.environ["GCP_PROJECT_ID"])

    def test_connection(self):
        try:
            list(self._client().list_entries(max_results=1, page_size=1))
            return {"ok": True, "identity": "project " + os.environ["GCP_PROJECT_ID"], "message": "Cloud Logging query succeeded."}
        except Exception as e:
            return {"ok": False, "message": f"{type(e).__name__}: {str(e)[:200]}"}

    def normalise(self, payload: Dict, ts=None):
        c = (payload or {}).get("connection", {}) or {}
        return make_event("gcp", event_time=ts, source_ip=c.get("src_ip"), destination_ip=c.get("dest_ip"), source_port=c.get("src_port"),
                          destination_port=c.get("dest_port"), protocol=c.get("protocol"), packets=payload.get("packets_sent", 0),
                          bytes=payload.get("bytes_sent", 0), action="", raw_ref={"project": os.environ.get("GCP_PROJECT_ID", "")})

    def fetch_events(self, limit=1000):
        flt = os.environ.get("GCP_FLOW_LOG_FILTER") or 'logName:"vpc_flows"'
        out = []
        for e in self._client().list_entries(filter_=flt, max_results=min(limit, 10000), order_by="timestamp desc"):
            payload = getattr(e, "payload", None)
            if isinstance(payload, dict):
                ev = self.normalise(payload, e.timestamp.timestamp() if getattr(e, "timestamp", None) else None)
                if ev:
                    out.append(ev)
        return out


PROVIDERS = {p.id: p for p in (AwsProvider(), AzureProvider(), GcpProvider())}
