import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ml.investigation import investigate, validate_alert
from integrations.cloud.aws_vpc_flow_logs import parse_line, parse_text

alert = {"id": 17, "risk_score": 82.9, "risk_level": "High", "drivers": ["anomaly", "baseline"],
         "anomaly": {"evidence": 0.95}, "baseline_deviation": {"evidence": 4.1},
         "context": {"destination_port": 22, "service": "SSH"}}
result = investigate(alert)
assert [s["stage"] for s in result["workflow"]] == ["evidence_collection", "evidence_validation", "threat_context", "response_planning"]
assert result["priority"] == "urgent_review" and result["alert_id"] == 17
assert any("not attack probabilities" in s for s in result["limitations"])
assert all("human" in s.lower() or "no host" in s.lower() for s in result["limitations"] if "Human" in s or "No host" in s)
try:
    validate_alert({"id": 1})
    raise AssertionError("missing fields not rejected")
except ValueError:
    pass
rows = parse_text(Path(__file__).resolve().parents[1].joinpath("fixtures/aws_vpc_flow_logs_sample.txt").read_text())
assert len(rows) == 2 and rows[0]["destination_port"] == 443 and rows[1]["action"] == "REJECT"
assert rows[0]["duration_seconds"] == 60 and rows[0]["collection_mode"] == "parsed_fixture_or_export"
try:
    parse_line("2 acct eni 999.1.1.1 10.0.0.1 1 80 6 1 1 10 20 ACCEPT OK")
    raise AssertionError("invalid IP not rejected")
except ValueError:
    pass
print("Investigation orchestration and AWS flow-log adapter tests passed")
