"""Threat-intelligence providers (AbuseIPDB, VirusTotal, AlienVault OTX). Keys come ONLY from environment variables.

Nothing is invented: if no provider is configured the agent reports exactly
"External threat intelligence is not configured." Private/reserved/documentation addresses are never sent out.
"""
import json
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable, Dict, List, Optional

from .base import ip_scope, utcnow

NOT_CONFIGURED = "External threat intelligence is not configured."


def default_http_get(url, headers, timeout):
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:                  # noqa: S310 (fixed https URLs)
            return r.status, json.loads(r.read().decode("utf-8")), dict(r.headers)
    except urllib.error.HTTPError as e:
        try:
            body = json.loads(e.read().decode("utf-8"))
        except Exception:
            body = {}
        return e.code, body, dict(e.headers or {})


class Provider:
    name = "base"
    env_key = ""

    def __init__(self, timeout=8.0):
        self.timeout = timeout
        self.backoff_until = 0.0

    @property
    def api_key(self):
        return os.environ.get(self.env_key, "").strip()

    def configured(self):
        return bool(self.api_key)

    def lookup(self, ip, http_get) -> Dict:
        raise NotImplementedError

    def _call(self, url, headers, http_get):
        if time.time() < self.backoff_until:
            return {"status": "rate_limited", "error": "provider in back-off after a rate-limit response"}
        try:
            code, body, hdr = http_get(url, headers, self.timeout)
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            return {"status": "error", "error": f"network error: {type(e).__name__}"}
        if code == 429:
            try:
                wait = float({k.lower(): v for k, v in hdr.items()}.get("retry-after", 60))
            except ValueError:
                wait = 60.0
            self.backoff_until = time.time() + min(wait, 3600)
            return {"status": "rate_limited", "error": "provider rate limit reached"}
        if code in (401, 403):
            return {"status": "error", "error": "provider rejected the API key"}      # key value never echoed
        if code != 200:
            return {"status": "error", "error": f"provider HTTP {code}"}
        return {"status": "ok", "body": body}


class AbuseIPDBProvider(Provider):
    name, env_key = "abuseipdb", "ABUSEIPDB_API_KEY"

    def lookup(self, ip, http_get):
        r = self._call("https://api.abuseipdb.com/api/v2/check?" + urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90}),
                       {"Key": self.api_key, "Accept": "application/json"}, http_get)
        if r["status"] != "ok":
            return r
        d = (r["body"] or {}).get("data", {})
        return {"status": "ok", "abuse_confidence_score": d.get("abuseConfidenceScore"), "total_reports": d.get("totalReports"),
                "country": d.get("countryCode"), "isp": d.get("isp"), "last_reported_at": d.get("lastReportedAt")}


class OTXProvider(Provider):
    name, env_key = "otx", "OTX_API_KEY"

    def lookup(self, ip, http_get):
        ver = "IPv6" if ":" in ip else "IPv4"
        r = self._call(f"https://otx.alienvault.com/api/v1/indicators/{ver}/{urllib.parse.quote(ip)}/general",
                       {"X-OTX-API-KEY": self.api_key, "Accept": "application/json"}, http_get)
        if r["status"] != "ok":
            return r
        b = r["body"] or {}
        return {"status": "ok", "pulse_count": (b.get("pulse_info") or {}).get("count"), "reputation": b.get("reputation"),
                "country": b.get("country_code")}


class VirusTotalProvider(Provider):
    name, env_key = "virustotal", "VIRUSTOTAL_API_KEY"

    def lookup(self, ip, http_get):
        r = self._call("https://www.virustotal.com/api/v3/ip_addresses/" + urllib.parse.quote(ip, safe=""),
                       {"x-apikey": self.api_key, "Accept": "application/json"}, http_get)
        if r["status"] != "ok": return r
        attrs = (r["body"] or {}).get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        return {"status": "ok", "reputation": attrs.get("reputation"), "last_analysis_stats": stats,
                "last_analysis_date": attrs.get("last_analysis_date")}


class MemoryCache:
    def __init__(self):
        self._d, self._lock = {}, threading.Lock()

    def get(self, key, ttl):
        with self._lock:
            v = self._d.get(key)
            return v[1] if v and time.time() - v[0] < ttl else None

    def set(self, key, value):
        with self._lock:
            self._d[key] = (time.time(), value)


class ThreatIntelService:
    def __init__(self, providers: Optional[List[Provider]] = None, cache=None, http_get: Callable = default_http_get,
                 ttl=3600, max_ips=10):
        self.providers = providers if providers is not None else [AbuseIPDBProvider(), VirusTotalProvider(), OTXProvider()]
        self.cache, self.http_get, self.ttl, self.max_ips = cache or MemoryCache(), http_get, ttl, max_ips

    def configured_providers(self):
        return [p for p in self.providers if p.configured()]

    def status(self):
        return {"configured": bool(self.configured_providers()),
                "providers": [{"name": p.name, "configured": p.configured(), "env_var": p.env_key} for p in self.providers],
                "message": "" if self.configured_providers() else NOT_CONFIGURED}

    def lookup(self, ip) -> List[Dict]:
        out = []
        for p in self.configured_providers():
            key = f"ti:{p.name}:{ip}"
            hit = self.cache.get(key, self.ttl)
            if hit is not None:
                out.append({**hit, "cached": True})
                continue
            r = p.lookup(ip, self.http_get)
            r.update({"provider": p.name, "ip": ip, "fetched_at": utcnow(), "cached": False})
            if r["status"] == "ok":
                self.cache.set(key, r)                 # only successful answers are cached
            out.append(r)
        return out
