"""HTTP smoke/validation check against a RUNNING backend (real sockets, real SSE). Prints PASS/FAIL per check and a summary.

Usage (Windows CMD, backend already running via start_backend.bat; run from the project root):
    .venv\\Scripts\\activate.bat
    python tests\\http_smoke_check.py [--host 127.0.0.1] [--port 8000]
Passwords are read from backend\\initial_credentials.txt, or from env ADMIN_PASSWORD / ANALYST_PASSWORD / VIEWER_PASSWORD.

SIDE EFFECTS (it uses the real API): registers + processes data\\sample_flows_with_ips.csv (creates alerts), resolves one alert,
starts/stops a PCAP replay and synthetic monitoring, and makes 14 bad login attempts (login is then rate-limited for ~1 minute).
Use a fresh database if you want clean dashboards afterwards (delete backend\\db.sqlite3, run setup again). Stdlib only.
"""
import argparse, http.client, json, os, re, sys, threading, time, uuid
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
ap = argparse.ArgumentParser(); ap.add_argument("--host", default="127.0.0.1"); ap.add_argument("--port", type=int, default=8000)
A = ap.parse_args()
H, P = A.host, A.port
def _pw(name):
    v = os.environ.get(name.upper() + "_PASSWORD")
    if v: return v
    f = ROOT / "backend" / "initial_credentials.txt"
    if f.is_file():
        m = re.search(rf"^{name}:\s*(\S+)", f.read_text(encoding="utf-8"), re.M)
        if m: return m.group(1)
    sys.exit(f"No password for '{name}': set {name.upper()}_PASSWORD or create backend\\initial_credentials.txt (setup_windows.bat does).")
PW = {n: _pw(n) for n in ("admin", "analyst", "viewer")}
SAMPLE_OK = str(ROOT / "data" / "sample_flows_with_ips.csv"); SAMPLE_BAD = str(ROOT / "data" / "sample_cicids.csv"); NOT_CSV = str(ROOT / "README.md")
R = []
def rec(name, ok, detail=""):
    R.append((name, bool(ok), detail)); print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""), flush=True)
def call(method, path, token=None, body=None, headers=None, raw=None):
    c = http.client.HTTPConnection(H, P, timeout=60)
    h = dict(headers or {})
    if token: h["Authorization"] = "Token " + token
    data = raw
    if body is not None: data = json.dumps(body).encode(); h["Content-Type"] = "application/json"
    c.request(method, path, body=data, headers=h)
    r = c.getresponse(); b = r.read()
    try: j = json.loads(b)
    except Exception: j = None
    hdr = {k.lower(): v for k, v in r.getheaders()}
    c.close(); return r.status, j, hdr, b
def login(u, p): 
    s, j, _, _ = call("POST", "/api/auth/login/", body={"username": u, "password": p}); return s, j

s, j, _, _ = call("GET", "/api/health/"); rec("health open without token", s == 200, j)
s, j, _, b = call("GET", "/api/overview/"); rec("overview without token -> 401", s == 401 and b"Traceback" not in b, s)
s, j = login("viewer", "wrong"); rec("bad password -> 401", s == 401, s)
tok = {}
for u, p, role in tuple((u, PW[u], u) for u in ("admin", "analyst", "viewer")):
    s, j = login(u, p); ok = s == 200 and j.get("role") == role; tok[u] = j.get("token") if ok else None; rec(f"login {u} -> role {role}", ok, j.get("role") if j else s)
s, j, _, _ = call("GET", "/api/auth/me/", tok["viewer"]); rec("token identifies user (/auth/me)", s == 200 and j["username"] == "viewer")
# roles
s, *_ = call("GET", "/api/overview/", tok["viewer"]); rec("viewer can read overview", s == 200, s)
for who, method, path, body, want, label in [
    ("viewer", "POST", "/api/agents/run/", {}, 403, "viewer cannot run agents"),
    ("viewer", "POST", "/api/monitoring/start/", {"kind": "synthetic_test"}, 403, "viewer cannot start monitoring"),
    ("viewer", "GET", "/api/audit/", None, 403, "viewer cannot read audit log"),
    ("analyst", "POST", "/api/monitoring/start/", {"kind": "synthetic_test"}, 403, "analyst cannot start monitoring"),
    ("analyst", "GET", "/api/audit/", None, 403, "analyst cannot read audit log"),
    ("analyst", "POST", "/api/cloud/aws/test/", {}, 403, "analyst cannot test cloud connection"),
    ("admin", "GET", "/api/audit/", None, 200, "admin can read audit log"),
    ("viewer", "POST", "/api/predict/", {"flows": []}, 400, "viewer may call predict (read-only computation; empty -> 400 not 403)")]:
    s, *_ = call(method, path, tok[who], body); rec(label, s == want, f"got {s}")
# CORS
s, _, h, _ = call("OPTIONS", "/api/overview/", headers={"Origin": "http://localhost:5173", "Access-Control-Request-Method": "GET", "Access-Control-Request-Headers": "authorization"})
rec("CORS allows http://localhost:5173", h.get("access-control-allow-origin") == "http://localhost:5173", h.get("access-control-allow-origin"))
s, _, h, _ = call("OPTIONS", "/api/overview/", headers={"Origin": "http://evil.example", "Access-Control-Request-Method": "GET"})
rec("CORS rejects unknown origin", "access-control-allow-origin" not in h, h.get("access-control-allow-origin"))
s, _, h, _ = call("GET", "/api/health/"); rec("security headers present", h.get("x-content-type-options") == "nosniff" and h.get("x-frame-options") == "DENY")
s, *_ = call("GET", "/api/monitoring/stream/"); rec("SSE stream without token -> 401", s == 401, s)

# ---- SSE over real HTTP
events, stream_info = [], {}
def reader():
    c = http.client.HTTPConnection(H, P, timeout=120)
    c.request("GET", "/api/monitoring/stream/", headers={"Authorization": "Token " + tok["viewer"], "Accept": "text/event-stream"})
    r = c.getresponse(); stream_info["status"] = r.status; stream_info["ctype"] = r.getheader("Content-Type")
    buf = b""
    while not stream_info.get("stop"):
        chunk = r.read1(4096) if hasattr(r, "read1") else r.read(1)
        if not chunk: break
        buf += chunk
        while b"\n\n" in buf:
            ev, buf = buf.split(b"\n\n", 1)
            t = [l[7:] for l in ev.split(b"\n") if l.startswith(b"event: ")]
            if t: events.append((time.time(), t[0].decode()))
    c.close()
th = threading.Thread(target=reader, daemon=True); th.start(); time.sleep(1.5)
rec("SSE opens with 200 text/event-stream", stream_info.get("status") == 200 and "text/event-stream" in (stream_info.get("ctype") or ""), stream_info)
rec("SSE sends initial status event immediately", any(e[1] == "status" for e in events), [e[1] for e in events])
t0 = time.time()
s, j, _, _ = call("POST", "/api/monitoring/start/", tok["admin"], {"kind": "pcap_file", "pcap_name": "test_traffic.pcap"})
rec("admin starts PCAP replay (202)", s == 202 and j.get("source_type") == "pcap_replay" and j.get("is_live_traffic") is False, (s, j.get("label") if j else None))
for _ in range(60):
    s, j, _, _ = call("GET", "/api/monitoring/status/", tok["viewer"])
    if not j["active"]: break
    time.sleep(0.5)
types = {e[1] for e in events}
rec("SSE delivered flows, alert, stats/status events during replay", {"flows", "alert"} <= types and ("stats" in types or "status" in types), sorted(types))
rec("replay finished with expected counts", j["status"] == "finished" and j["packets_captured"] == 1283 and j["flows_analysed"] > 400, {k: j.get(k) for k in ("status", "packets_captured", "flows_analysed", "suspicious", "alerts")})
first_alert = next((e[0] for e in events if e[1] == "alert"), None)
rec("first alert streamed within replay window", first_alert is not None and first_alert - t0 < 30, None if first_alert is None else round(first_alert - t0, 2))
# safe start/stop
s, j, _, _ = call("POST", "/api/monitoring/start/", tok["admin"], {"kind": "synthetic_test", "scenario": "mixed"}); rec("start synthetic test traffic", s == 202 and "not live" in j["label"].lower(), j.get("label") if j else s)
s, j, _, _ = call("POST", "/api/monitoring/start/", tok["admin"], {"kind": "synthetic_test"}); rec("second start while running -> 409", s == 409, s)
time.sleep(2)
t1 = time.time(); s, j, _, _ = call("POST", "/api/monitoring/stop/", tok["admin"], {}); dt = time.time() - t1
rec("stop returns stopped=true quickly", s == 200 and j.get("stopped") is True and dt < 15, round(dt, 2))
time.sleep(1.0); s, j, _, _ = call("GET", "/api/monitoring/status/", tok["viewer"]); rec("after stop: not active, status stopped", j["active"] is False and j["status"] in ("stopped", "finished"), j["status"])
s, j, _, _ = call("POST", "/api/monitoring/start/", tok["admin"], {"kind": "live", "interface": "lo"}); rec("live start without authorised flag -> 422", s == 422, s)
s, j, _, _ = call("POST", "/api/monitoring/start/", tok["admin"], {"kind": "live", "interface": "no_such_if0", "authorised": True}); rec("live start on bad interface accepted then fails gracefully", s == 202, s)
time.sleep(3); s, j, _, _ = call("GET", "/api/monitoring/status/", tok["viewer"]); rec("bad interface -> status failed with message", j["status"] == "failed" and bool(j["error"]), j.get("error"))
s, j, _, _ = call("POST", "/api/monitoring/stop/", tok["admin"], {}); rec("stop after failure is harmless", s == 200, s)
stream_info["stop"] = True

# ---- dataset pipeline over HTTP
boundary = uuid.uuid4().hex
def upload(path, name, token):
    data = open(path, "rb").read()
    body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\nContent-Type: text/csv\r\n\r\n").encode() + data + f"\r\n--{boundary}--\r\n".encode()
    return call("POST", "/api/datasets/", token, raw=body, headers={"Content-Type": f"multipart/form-data; boundary={boundary}"})
s, j, _, _ = upload(SAMPLE_BAD, "legacy.csv", tok["analyst"]); rec("upload invalid CSV -> 422 listing missing columns", s == 422 and j["status"] == "invalid" and j["validation"]["missing_required"], s)
s, j, _, _ = upload(NOT_CSV, "x.md", tok["analyst"]); rec("upload non-CSV -> 400", s == 400, s)
s, j, _, _ = upload(SAMPLE_OK, "sample.csv", tok["viewer"]); rec("viewer upload -> 403", s == 403, s)
s, j, _, _ = upload(SAMPLE_OK, "sample.csv", tok["analyst"]); rec("analyst upload valid CSV -> 201", s == 201 and j["status"] == "valid" and j["has_ip"], s)
ds = j["id"]
s, j, _, _ = call("POST", f"/api/datasets/{ds}/process/", tok["analyst"], {}); rec("start processing -> 202", s == 202, s)
job = j["id"]
for _ in range(120):
    s, j, _, _ = call("GET", f"/api/jobs/{job}/", tok["viewer"])
    if j["status"] in ("completed", "failed"): break
    time.sleep(0.5)
rec("job completes", j["status"] == "completed" and j["rows_processed"] == 750 and j["progress"] == 1.0, {k: j[k] for k in ("status", "rows_processed", "error")})
s, a, _, _ = call("GET", "/api/threat-alerts/?mode=dataset&ordering=risk", tok["viewer"]); cats = [x["category"] for x in a["results"]]
rec("dataset alerts raised (scan, flood, brute-force)", a["count"] >= 3 and any("Port Scan" in c for c in cats) and any("DoS" in c or "DDoS" in c for c in cats) and any("Brute" in c for c in cats), cats)
s, _, h, b = call("GET", f"/api/jobs/{job}/export/?format=csv", tok["viewer"]); rec("job export CSV downloads", s == 200 and b.startswith(b"flow_id,"), len(b))
s, _, h, b = call("GET", "/api/exports/alerts/", tok["viewer"]); rec("alerts export CSV downloads", s == 200 and b"id,status,severity" in b)
aid = a["results"][0]["id"]
s, d, _, _ = call("GET", f"/api/threat-alerts/{aid}/", tok["viewer"]); iid = d["investigation_id"]
s, r, _, b = call("GET", f"/api/investigations/{iid}/report/?format=md", tok["viewer"]); rec("investigation report (markdown) renders", s == 200 and b"Attack hypotheses (unconfirmed)" in b)
for to, note, want in (("acknowledged", "", 200), ("new", "", 409), ("investigating", "", 200), ("resolved", "", 422), ("resolved", "benign test", 200)):
    s, *_ = call("POST", f"/api/threat-alerts/{aid}/transition/", tok["analyst"], {"to": to, "note": note}); rec(f"alert transition -> {to} {'(no note)' if not note else ''}".strip(), s == want, s)
s, *_ = call("POST", f"/api/threat-alerts/{aid}/transition/", tok["viewer"], {"to": "acknowledged"}); rec("viewer cannot change alert status", s == 403)
s, j, _, _ = call("GET", "/api/agents/", tok["viewer"]); rec("agents endpoint lists six agents with real last runs", len(j["agents"]) == 6 and all(a["last_run"] for a in j["agents"]))
s, j, _, _ = call("GET", "/api/settings/", tok["admin"]); txt = json.dumps(j); rec("settings reports not-configured honestly and leaks no secrets", s == 200 and j["gemini"]["configured"] is False and not any(p in txt for p in PW.values()))
s, j, _, _ = call("GET", "/api/cloud/providers/", tok["viewer"]); rec("cloud shows Not configured (no fake connected)", all(p["state"] == "not_configured" for p in j["providers"]))
# throttle last (consumes the login budget)
codes = [login("viewer", "wrong")[0] for _ in range(14)]; rec("login rate limit triggers 429", 429 in codes, codes)
print("\nSUMMARY: %d passed, %d failed, %d total" % (sum(r[1] for r in R), sum(not r[1] for r in R), len(R)))
sys.exit(0 if all(r[1] for r in R) else 1)
