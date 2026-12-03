"""Mocked contract tests for AbuseIPDB, VirusTotal and AlienVault OTX adapters."""
import os
import sys
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
from hunter.services import threat_intel as ti


class FakeResponse:
    status = 200
    def __init__(self, payload): self.payload = payload
    def read(self):
        import json
        return json.dumps(self.payload).encode()
    def __enter__(self): return self
    def __exit__(self, *args): return False


def main():
    os.environ.update({"ABUSEIPDB_API_KEY": "mock-abuse-key", "VIRUSTOTAL_API_KEY": "mock-vt-key", "OTX_API_KEY": "mock-otx-key"})
    calls = []
    def fake_open(request, timeout):
        calls.append((request.full_url, dict(request.header_items()), timeout))
        if "abuseipdb" in request.full_url:
            return FakeResponse({"data": {"abuseConfidenceScore": 12, "totalReports": 3, "countryCode": "US", "isp": "Example ISP"}})
        if "virustotal" in request.full_url:
            return FakeResponse({"data": {"attributes": {"reputation": 5, "last_analysis_stats": {"malicious": 1, "harmless": 8}}}})
        return FakeResponse({"pulse_info": {"count": 2}, "reputation": 0})

    with patch.object(ti, "urlopen", side_effect=fake_open):
        status, data = ti.lookup("abuseipdb", "ip", "8.8.8.8")
        assert status == "confirmed" and data["abuse_confidence_score"] == 12
        status, data = ti.lookup("virustotal", "domain", "example.com")
        assert status == "confirmed" and data["reputation"] == 5
        status, data = ti.lookup("otx", "hash", "a" * 64)
        assert status == "confirmed" and data["pulse_info"]["count"] == 2
    assert len(calls) == 3 and all(c[2] == ti.TIMEOUT for c in calls)
    assert any("api.abuseipdb.com" in c[0] for c in calls)
    assert any("virustotal.com/api/v3/domains/example.com" in c[0] for c in calls)
    assert any("otx.alienvault.com" in c[0] for c in calls)
    assert all("mock-" not in repr(x) for x in (data,))

    def rate_limited(request, timeout):
        raise HTTPError(request.full_url, 429, "rate limited", {}, None)
    with patch.object(ti, "urlopen", side_effect=rate_limited):
        status, data = ti.lookup("abuseipdb", "ip", "1.1.1.1")
        assert status == "rate_limited" and "rate limit" in data["message"].lower()

    with patch.object(ti, "urlopen", side_effect=TimeoutError("timeout")):
        status, data = ti.lookup("virustotal", "ip", "1.1.1.1")
        assert status == "unavailable"

    os.environ.pop("ABUSEIPDB_API_KEY", None)
    os.environ.pop("VIRUSTOTAL_API_KEY", None)
    os.environ.pop("OTX_API_KEY", None)
    for provider in ("abuseipdb", "virustotal", "otx"):
        status, _ = ti.lookup(provider, "ip", "8.8.8.8")
        assert status == "not_configured"
    print("PASS: AbuseIPDB, VirusTotal and OTX mocked requests, parsing, timeouts, rate limits and missing-key handling")


if __name__ == "__main__":
    main()
