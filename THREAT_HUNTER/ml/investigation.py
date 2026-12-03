"""Deterministic, auditable investigation workflow for stored network alerts.

This module deliberately does not call an LLM or perform containment. Every conclusion is
labelled as a hypothesis and tied to stored evidence; a human analyst owns the verdict.
"""
from datetime import datetime, timezone

PLAYBOOK_VERSION = "1.0"


def validate_alert(alert):
    required = ("id", "risk_score", "risk_level", "drivers", "anomaly", "baseline_deviation", "context")
    missing = [key for key in required if key not in alert]
    if missing:
        raise ValueError("Alert is missing required evidence fields: " + ", ".join(missing))
    if alert["risk_level"] not in {"Low", "Medium", "High"}:
        raise ValueError("Unknown risk level")
    score = float(alert["risk_score"])
    if not 0 <= score <= 100:
        raise ValueError("Risk score must be between 0 and 100")
    return True


def investigate(alert):
    """Run evidence validation, contextual triage, ATT&CK hypothesis mapping and safe planning."""
    validate_alert(alert)
    context = alert.get("context") or {}
    port = context.get("destination_port", context.get("port"))
    service = str(context.get("service") or (f"port {port}" if port is not None else "unknown service"))
    drivers = [str(x) for x in (alert.get("drivers") or [])]
    an = alert.get("anomaly") or {}
    baseline = alert.get("baseline_deviation") or {}
    evidence = []
    if an.get("evidence") is not None:
        evidence.append({"source": "model_inference", "finding": "Isolation Forest anomaly evidence is present.", "value": an.get("evidence")})
    if baseline.get("evidence") is not None:
        evidence.append({"source": "observed_feature", "finding": "Service baseline-deviation evidence is present.", "value": baseline.get("evidence")})
    if drivers:
        evidence.append({"source": "existing_alert", "finding": "Stored alert drivers", "value": drivers})
    if port is not None:
        evidence.append({"source": "observed_feature", "finding": "Destination service context", "value": {"port": port, "service": service}})

    hypotheses = []
    port_num = int(port) if str(port).isdigit() else None
    driver_text = " ".join(drivers).lower()
    if port_num in {22, 23, 3389, 5900} or any(k in driver_text for k in ("connection rate", "packet rate", "flow rate")):
        hypotheses.append({"label": "Possible remote-access abuse or scanning", "mitre_attack": ["T1021", "T1046"], "confidence": "low", "reason": "Port/service context or rate-related signal is compatible with these behaviours, but is not proof."})
    if port_num in {80, 443, 8080, 8443}:
        hypotheses.append({"label": "Possible web-service probing or unusual application traffic", "mitre_attack": ["T1190"], "confidence": "low", "reason": "Web service context can be relevant; payload, HTTP and host logs are needed to validate."})
    if not hypotheses:
        hypotheses.append({"label": "Undetermined anomalous network behaviour", "mitre_attack": [], "confidence": "low", "reason": "Available flow-level evidence does not support a more specific classification."})

    score = float(alert["risk_score"])
    if alert["risk_level"] == "High" or score >= 60:
        priority = "urgent_review"
        actions = ["Validate the source and destination against asset inventory and approved change windows.", "Correlate with host, identity, DNS and firewall logs around the event time.", "If corroborated, follow the organisation's approved incident-response process and obtain human approval before containment."]
    elif alert["risk_level"] == "Medium" or score >= 30:
        priority = "review"
        actions = ["Check whether this flow is expected for the destination service and asset owner.", "Compare nearby flows and correlate with DNS, identity and host telemetry.", "Record benign explanations or escalate if independent evidence corroborates the alert."]
    else:
        priority = "monitor"
        actions = ["Retain the event for trend analysis and compare with subsequent activity."]

    return {
        "playbook_version": PLAYBOOK_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "workflow": [
            {"stage": "evidence_collection", "status": "complete", "items": len(evidence)},
            {"stage": "evidence_validation", "status": "complete", "result": "stored alert fields validated"},
            {"stage": "threat_context", "status": "complete", "hypotheses": len(hypotheses)},
            {"stage": "response_planning", "status": "complete", "priority": priority},
        ],
        "alert_id": alert["id"], "priority": priority, "evidence": evidence,
        "hypotheses": hypotheses, "recommended_steps": actions,
        "limitations": ["Anomaly and risk scores are prioritisation signals, not attack probabilities.", "ATT&CK mappings are low-confidence hypotheses, not confirmed techniques.", "No host/cloud containment or other external action was performed.", "Human analyst must set the final investigation verdict."],
    }
