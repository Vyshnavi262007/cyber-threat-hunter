"""Hybrid-cloud inventory and deterministic multi-agent orchestration APIs.

AWS records are parsed and normalized, but are not scored as CICIDS flows: their schema is
not interchangeable with the trained 21-feature CICIDS model. No external cloud polling or
containment is performed by these endpoints.
"""
from django.db import transaction
from rest_framework import status
from rest_framework.response import Response
from rest_framework.views import APIView
from integrations.cloud.aws_vpc_flow_logs import parse_text
from integrations.cloud.aws_collector import collect_configured_stream
from .models import Alert, AgentExecution, CloudFlowRecord, Flow

AGENTS = [
    ("collection", "Data Collection Agent", "Collects available local and cloud flow records"),
    ("detection", "Threat Detection Agent", "Summarizes stored model alerts without changing predictions"),
    ("validation", "Evidence Validation Agent", "Checks evidence completeness and source provenance"),
    ("intelligence", "Threat Intelligence Agent", "Builds cautious context hypotheses from available flow evidence"),
    ("investigation", "Investigation Agent", "Correlates alert and normalized cloud-flow context"),
    ("response", "Response Planning Agent", "Produces human-reviewed advisory next steps"),
]

class HybridCloudView(APIView):
    def get(self, request):
        counts = {"aws_vpc_flow_logs": CloudFlowRecord.objects.filter(source="aws_vpc_flow_logs").count(),
                  "on_prem": Flow.objects.count()}
        latest = list(CloudFlowRecord.objects.order_by("-id").values("id", "source", "source_ip", "destination_ip",
            "destination_port", "protocol", "packets", "bytes", "action", "collection_mode", "collected_at")[:20])
        return Response({"sources": [{"id":"on_prem", "name":"On-premises", "mode":"API/import", "status":"available"},
                                    {"id":"aws_vpc_flow_logs", "name":"AWS VPC Flow Logs", "mode":"fixture/export upload", "status":"parser_ready_not_live_connected"}],
                         "counts": counts, "total_normalized_records": sum(counts.values()), "records": latest,
                         "schema_note":"Provider-neutral flow metadata. AWS records are not fed into the CICIDS Isolation Forest because the feature schemas differ.",
                         "live_collection_enabled": False})

class AwsFlowIngestView(APIView):
    def post(self, request):
        if not isinstance(request.data, dict) or not isinstance(request.data.get("text"), str):
            return Response({"error":"Send JSON with a 'text' field containing exported AWS VPC Flow Log lines."}, status=400)
        if len(request.data["text"]) > 2_000_000:
            return Response({"error":"Import is limited to 2 MB per request."}, status=413)
        try:
            records = parse_text(request.data["text"], request.data.get("fields"))
            if len(records) > 5000:
                return Response({"error":"Import is limited to 5,000 records per request."}, status=413)
        except (ValueError, TypeError) as exc:
            return Response({"error":str(exc)}, status=400)
        usable = [r for r in records if r.get("usable")]
        with transaction.atomic():
            for r in usable:
                CloudFlowRecord.objects.create(source="aws_vpc_flow_logs", source_ip=r["source_ip"], destination_ip=r["destination_ip"],
                    source_port=r["source_port"], destination_port=r["destination_port"], protocol=r["protocol"], packets=r["packets"],
                    bytes=r["bytes"], action=r["action"], duration_seconds=r["duration_seconds"], collection_mode="uploaded_export",
                    raw_metadata={"source_provider":r["source_provider"], "source_status":r["source_status"]})
        return Response({"received":len(records), "stored":len(usable), "skipped":len(records)-len(usable),
                         "scoring_status":"not_scored", "message":"Normalized AWS flow metadata stored. CICIDS model scoring was not attempted because schemas differ."}, status=status.HTTP_201_CREATED)

class AwsFlowCollectView(APIView):
    """One-shot pull from a configured CloudWatch Logs stream; no continuous polling."""
    def post(self, request):
        try:
            lines = collect_configured_stream()
            records = parse_text("\n".join(lines))
        except (RuntimeError, ValueError, TypeError) as exc:
            return Response({"error": str(exc), "collection_mode": "live_one_shot"}, status=400)
        usable = [r for r in records if r.get("usable")]
        with transaction.atomic():
            for r in usable:
                CloudFlowRecord.objects.create(source="aws_vpc_flow_logs", source_ip=r["source_ip"], destination_ip=r["destination_ip"],
                    source_port=r["source_port"], destination_port=r["destination_port"], protocol=r["protocol"], packets=r["packets"],
                    bytes=r["bytes"], action=r["action"], duration_seconds=r["duration_seconds"], collection_mode="aws_cloudwatch_one_shot",
                    raw_metadata={"source_provider": r["source_provider"], "source_status": r["source_status"]})
        return Response({"received": len(records), "stored": len(usable), "skipped": len(records)-len(usable),
                         "collection_mode": "aws_cloudwatch_one_shot", "scoring_status": "not_scored"}, status=201)


class AgentStatusView(APIView):
    def get(self, request):
        latest = AgentExecution.objects.order_by("-id").first()
        return Response({"agents":[{"id":i,"name":n,"responsibility":d,"execution_mode":"deterministic"} for i,n,d in AGENTS],
                         "latest_execution": ({"id":latest.id,"created_at":latest.created_at.isoformat(),"status":latest.status,"result":latest.result} if latest else None),
                         "note":"These are deterministic software agents/modules, not independent LLMs. They do not change ML predictions or take containment actions."})

class RunAgentsView(APIView):
    """Execute six deterministic, bounded agents and persist their structured outputs."""
    def post(self, request):
        alerts = list(Alert.objects.select_related("flow").order_by("-id")[:25])
        cloud_records = list(CloudFlowRecord.objects.order_by("-id")[:100])
        local_total = Flow.objects.count()
        cloud_total = CloudFlowRecord.objects.count()

        # Agent 1: inventory/collection. Inputs are existing persisted records, not a claim of live collection.
        collection = {"local_scored_flows_available": local_total, "cloud_normalized_records_available": cloud_total,
                      "cloud_sources": sorted(set(r.source for r in cloud_records)),
                      "collection_modes": sorted(set(r.collection_mode for r in cloud_records))}
        # Agent 2: detection triage from immutable alert-time model outputs.
        detection = {"alerts_reviewed": len(alerts), "high": sum(a.risk_level == "High" for a in alerts),
                     "medium": sum(a.risk_level == "Medium" for a in alerts),
                     "anomaly_signal_count": sum(bool(a.anomaly) for a in alerts),
                     "baseline_signal_count": sum(bool(a.baseline_deviation) for a in alerts),
                     "predictions_modified": False}
        # Agent 3: validate required evidence and numeric ranges.
        invalid = []
        for a in alerts:
            if not isinstance(a.anomaly, dict) or not isinstance(a.baseline_deviation, dict) or not isinstance(a.context, dict):
                invalid.append(a.id)
            elif not (0 <= float(a.risk_score) <= 100):
                invalid.append(a.id)
        validation = {"alerts_checked": len(alerts), "invalid_alert_ids": invalid,
                      "valid_alerts": len(alerts)-len(invalid), "validation_passed": not invalid}
        # Agent 4: bounded context hypothesis; no ATT&CK claim without sufficient evidence.
        port_counts = {}
        for a in alerts:
            port = str(a.context.get("port", "unknown"))
            port_counts[port] = port_counts.get(port, 0) + 1
        intelligence = {"common_ports_in_review_set": sorted(port_counts.items(), key=lambda x: x[1], reverse=True)[:5],
                        "hypothesis": "Unusual network behaviour requiring host and service context" if alerts else "No alerts available",
                        "confidence": "low", "confirmed_attack": False}
        # Agent 5: correlate only fields that both normalized sources actually expose.
        local_feature_schema = "CICIDS behavioral features; no source/destination IP fields"
        investigation = {"alerts_correlated": len(alerts), "cloud_records_examined": len(cloud_records),
                         "cross_source_ip_correlation": "not_available_local_flow_schema_has_no_ip_addresses",
                         "local_schema_note": local_feature_schema}
        # Agent 6: safe, human-approved response plan.
        response = {"recommendations": ["Validate source/destination assets and approved change windows.",
                         "Correlate host, identity, DNS, firewall and cloud audit logs around the event time.",
                         "Escalate through the approved incident-response process only when corroborated."],
                    "human_approval_required": True, "automated_action": "none"}
        stages = [
            {"agent_id":"collection", "status":"completed", "output":collection},
            {"agent_id":"detection", "status":"completed", "output":detection},
            {"agent_id":"validation", "status":"completed" if not invalid else "completed_with_findings", "output":validation},
            {"agent_id":"intelligence", "status":"completed", "output":intelligence},
            {"agent_id":"investigation", "status":"completed", "output":investigation},
            {"agent_id":"response", "status":"completed", "output":response},
        ]
        result={"agents":stages,"summary":{"agents_completed":len(stages),"alerts_reviewed":len(alerts),
                "local_flows_available":local_total,"cloud_records_available":cloud_total,"validation_passed":not invalid},
                "limitations":["Agents are deterministic software modules, not independent LLMs.",
                "AWS records are normalized but not scored by the CICIDS model because feature schemas differ.",
                "Cross-source IP correlation is unavailable because the local CICIDS flow schema has no IP addresses.",
                "CloudWatch collection is one-shot and requires AWS credentials and configuration.",
                "No blocking, isolation, quarantine or external response action is performed."]}
        run=AgentExecution.objects.create(result=result)
        result["execution_id"]=run.id
        result["created_at"]=run.created_at.isoformat()
        return Response(result,status=201)
