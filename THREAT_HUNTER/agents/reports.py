"""Incident report rendering (Markdown / HTML / JSON). Output states what is evidence, ML output, hypothesis, and action."""
import html
import json


def _list(items):
    return "\n".join(f"- {i}" for i in items) if items else "- (none)"


def render_markdown(alert: dict, inv: dict, agents: list, notes: list, actions: list) -> str:
    risk = inv.get("risk", {})
    L = [f"# Incident report: {inv.get('title', alert.get('title'))}", "",
         f"- Alert ID: {alert['id']}  |  Status: {alert['status']}  |  Severity: **{alert['severity']}** (risk {alert['risk_score']}/100)",
         f"- Detected: {alert['detected_at']}  |  First seen: {alert['first_seen']}  |  Last seen: {alert['last_seen']}",
         f"- Source: {alert.get('source_ip') or 'not recorded'}  ->  {alert.get('destination_ip') or 'not recorded'}:{alert.get('destination_port')}",
         f"- Mode: {alert['mode']}  |  Detection source: {alert['detection_source']}  |  Flows: {alert['flow_count']}", "",
         "> This report describes hypotheses for analyst review. Nothing here is a confirmed attack, and the risk score is a triage priority, not a probability.", "",
         "## Summary", inv.get("summary", ""), "", "## Observed evidence",
         _list([f"Source IPs: {', '.join(inv.get('evidence', {}).get('source_ips', [])) or 'n/a'}",
                f"Destination ports: {inv.get('evidence', {}).get('destination_ports', [])}",
                *inv.get("evidence", {}).get("traffic_indicators", [])]), "", "## ML predictions (ranking scores, not probabilities)"]
    ml = inv.get("evidence", {}).get("ml", {})
    for k in ("supervised", "unsupervised"):
        if ml.get(k) and ml[k].get("available"):
            L.append(f"- {k}: {ml[k].get('model')}: flagged {ml[k].get('flagged')} flows ({ml[k].get('flagged_share')})")
    L += ["", "## Attack hypotheses (unconfirmed)"]
    for h in inv.get("hypotheses", []):
        m = ", ".join(f"{x['id']} {x['name']}" for x in h.get("mitre", [])) or "no ATT&CK mapping asserted"
        L.append(f"- **{h['category']}** (confidence {h['confidence']}; {m}): {h['basis']}")
    L += ["", "## Risk explanation", risk.get("explanation", ""), "", "## Agent results"]
    for a in agents:
        L.append(f"- **{a['agent_name']}** [{a['status']}, {a['duration_ms']} ms]: {a['summary']}")
    sec = inv.get("llm_sections")
    L += ["", f"## Language-model commentary ({inv.get('llm', {}).get('source', 'deterministic')})"]
    if sec:
        L += [sec.get("analyst_summary", ""), "", "Possible explanations:", _list(sec.get("possible_explanations", [])),
              "", "Unconfirmed hypotheses:", _list(sec.get("unconfirmed_hypotheses", []))]
    else:
        L.append("No LLM-generated text (deterministic investigation only).")
    L += ["", "## Recommended actions (none executed automatically)"]
    L += [f"- {a['action']}" + (" [requires analyst approval]" if a.get("requires_approval") else "") for a in inv.get("recommended_actions", [])]
    L += ["", "## Analyst notes", _list([f"{n['created_at']} {n['author']}: {n['text']}" for n in notes]),
          "", "## Analyst actions", _list([f"{a['created_at']} {a['actor']}: {a['action']} {a.get('from_status','')}->{a.get('to_status','')} {a.get('note','')}" for a in actions])]
    return "\n".join(L) + "\n"


def render_html(md: str) -> str:
    return ("<!doctype html><meta charset='utf-8'><title>Incident report</title><body style='font-family:sans-serif;max-width:900px;margin:2rem auto'>"
            "<pre style='white-space:pre-wrap'>" + html.escape(md) + "</pre></body>")
