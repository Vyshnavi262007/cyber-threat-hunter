"""Packet parsing, pcap/pcapng reading, flow assembly, feature compatibility, monitor engine (no network, no root needed)."""
import os, struct, sys, tempfile, time
sys.path.insert(0, ".")
import numpy as np, pandas as pd
from capture import FlowAssembler, MonitorEngine, PcapFileProvider, SyntheticProvider, parse_frame, CaptureUnavailable
from capture.packets import PacketRecord
from capture.pcap import build_ethernet_frame as F, read_pcap, write_pcap, PcapFormatError
from capture.providers import LinuxRawSocketProvider, ScapyProvider, capabilities
from ml.features import REQUIRED_COLUMNS, build_features

SYN, ACK, PSH, FIN, RST = 2, 16, 8, 1, 4
tmp = tempfile.mkdtemp()

# --- parsing: valid TCP/UDP/ICMP
t = parse_frame(F("10.0.0.1", "10.0.0.2", 1234, 80, "tcp", SYN | ACK, 100, 4096), 1.0)
assert (t.src_ip, t.dst_port, t.protocol, t.payload_len, t.tcp_window) == ("10.0.0.1", 80, 6, 100, 4096) and t.tcp_flags == SYN | ACK
u = parse_frame(F("10.0.0.1", "10.0.0.2", 5000, 53, "udp", payload_len=20), 1.0)
assert u.protocol == 17 and u.payload_len == 20
i = parse_frame(F("10.0.0.1", "10.0.0.2", 0, 0, "icmp", payload_len=8), 1.0)
assert i.protocol == 1 and i.icmp_type == 8
# --- malformed / truncated / non-IP frames never raise
good = F("10.0.0.1", "10.0.0.2", 1, 2)
for bad in (b"", b"\x00" * 5, good[:20], good[:40], b"\xff" * 60, good[:14] + b"\x60" + b"\x00" * 50):
    assert parse_frame(bad, 0.0) is None or isinstance(parse_frame(bad, 0.0), PacketRecord)
assert parse_frame(b"\x00" * 12 + b"\x08\x06" + b"\x00" * 40, 0.0) is None          # ARP is ignored
# PRIVACY: PacketRecord has no payload field
assert not any("payload_bytes" in f or f == "data" for f in PacketRecord.__dataclass_fields__)

# --- pcap round trip + corrupt files
p = os.path.join(tmp, "a.pcap")
write_pcap(p, [(1.5, good), (2.5, good)])
rows = list(read_pcap(p))
assert len(rows) == 2 and abs(rows[0][0] - 1.5) < 1e-6 and rows[0][1] == 1
open(os.path.join(tmp, "bad.pcap"), "wb").write(b"NOTAPCAP" * 10)
try:
    list(read_pcap(os.path.join(tmp, "bad.pcap"))); raise SystemExit("should fail")
except PcapFormatError:
    pass
# minimal pcapng (SHB + IDB + EPB)
def blk(t, body):
    n = 12 + len(body); pad = (-len(body)) % 4
    return struct.pack("<II", t, n + pad) + body + b"\0" * pad + struct.pack("<I", n + pad)
shb = blk(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
idb = blk(1, struct.pack("<HHI", 1, 0, 65535))
ts = int(3.0e6)
epb = blk(6, struct.pack("<IIIII", 0, 0, ts, len(good), len(good)) + good)
open(os.path.join(tmp, "n.pcapng"), "wb").write(shb + idb + epb)
r = list(read_pcap(os.path.join(tmp, "n.pcapng")))
assert len(r) == 1 and abs(r[0][0] - 3.0) < 1e-3 and parse_frame(r[0][2], r[0][0]).dst_port == 2

# --- flow assembly: direction, counts, tcp close, idle timeout
def pk(ts, s, d, sp, dp, fl, pl=0, proto=6, win=1000):
    return PacketRecord(ts, s, d, sp, dp, proto, 40 + pl, pl, fl, win)
fa = FlowAssembler(idle_timeout=5)
done = []
for p_ in [pk(0, "a", "b", 1, 80, SYN, 0, win=111), pk(.1, "b", "a", 80, 1, SYN | ACK, 0, win=222), pk(.2, "a", "b", 1, 80, PSH | ACK, 100),
           pk(.3, "b", "a", 80, 1, PSH | ACK, 300), pk(.4, "a", "b", 1, 80, FIN | ACK), pk(.5, "b", "a", 80, 1, FIN | ACK)]:
    done += fa.add_packet(p_)
assert len(done) == 1 and done[0].end_reason == "tcp_close"
f = done[0]
assert (f.fwd_packets, f.bwd_packets, f.fwd_bytes, f.bwd_bytes, f.dst_port) == (3, 3, 100, 300, 80)
assert (f.init_win_fwd, f.init_win_bwd, f.syn, f.fin) == (111, 222, 2, 2) and abs(f.duration_us - 5e5) < 1
assert fa.active_flows == 0
fa.add_packet(pk(0, "a", "c", 9, 22, SYN)); assert fa.active_flows == 1
assert fa.expire(3) == [] and len(fa.expire(10)) == 1                      # idle timeout
fa2 = FlowAssembler(max_flows=3)                                            # table cap -> eviction, never unbounded memory
ev = []
for n in range(10):
    ev += fa2.add_packet(pk(n, "a", "b", 1000 + n, 80, SYN))
assert fa2.active_flows <= 3 and fa2.evicted == 7 and len(ev) == 7
fa3 = FlowAssembler(max_flow_duration=2)                                    # long flow is split
out = []
for n in range(6):
    out += fa3.add_packet(pk(n, "a", "b", 1, 80, ACK, 10))
assert any(o.end_reason == "max_duration" for o in out)
# udp + icmp
fa4 = FlowAssembler()
fa4.add_packet(pk(0, "a", "b", 5, 53, 0, 30, proto=17)); fa4.add_packet(pk(.1, "b", "a", 53, 5, 0, 60, proto=17))
fa4.add_packet(PacketRecord(0, "a", "b", 0, 0, 1, 60, 32, icmp_type=8))
fl = fa4.flush(); assert sorted(x.protocol for x in fl) == [1, 17]

# --- feature compatibility with the training pipeline
rows = [x.to_cicids_row() for x in fl + [f]]
assert all(c in rows[0] for c in REQUIRED_COLUMNS)
X, ctx = build_features(pd.DataFrame(rows))
assert np.isfinite(X.to_numpy()).all() and X.shape[1] == 21

# --- monitor engine with pcap replay (fixture) and synthetic provider; start/stop
fx = "fixtures/test_traffic.pcap"
got = []
m = MonitorEngine(PcapFileProvider(fx), lambda b: got.extend(b), window_seconds=0.1)
m.start()
while m.alive: time.sleep(0.05)
s = m.stats()
assert s["status"] == "finished" and s["packets_captured"] == 1283 and s["flows_generated"] == len(got) > 400 and s["source_type"] == "pcap_replay"
assert {g.source_type for g in got} == {"pcap_replay"}
scan = [g for g in got if g.src_ip == "203.0.113.50"]; assert len(scan) == 120 and len({g.dst_port for g in scan}) == 120
got2 = []
m2 = MonitorEngine(SyntheticProvider("scan", 10, realtime=True), lambda b: got2.extend(b), window_seconds=0.1)
m2.start(); time.sleep(0.3); assert m2.stop(10); assert m2.status in ("stopped", "finished")
assert {g.source_type for g in got2} <= {"synthetic_test"}                   # never labelled live
# callback failure must not kill capture
m3 = MonitorEngine(PcapFileProvider(fx), lambda b: 1 / 0, window_seconds=0.05); m3.start()
while m3.alive: time.sleep(0.05)
assert m3.status == "finished"
# unavailable capture is reported, not raised
m4 = MonitorEngine(PcapFileProvider("/nonexistent.pcap"), lambda b: None); m4.start()
while m4.alive: time.sleep(0.05)
assert m4.status == "failed" and "Cannot read" in m4.error
if hasattr(__import__("socket"), "AF_PACKET"):
    m5 = MonitorEngine(LinuxRawSocketProvider("no_such_if0"), lambda b: None); m5.start()
    while m5.alive: time.sleep(0.05)
    assert m5.status == "failed" and m5.error_hint is not None
assert "live_capture_possible" in capabilities()
# --- REAL live capture on loopback (own machine) - flows must be emitted while the wire is quiet (idle ticks)
if hasattr(__import__("socket"), "AF_PACKET"):
    import socket as _s, threading as _t
    try:
        live = []
        ml = MonitorEngine(LinuxRawSocketProvider("lo"), lambda b: live.extend(b), window_seconds=0.3, idle_timeout=1.0); ml.start(); time.sleep(0.6)
        if ml.status == "failed":
            print("NOTE: raw socket not permitted here; live loopback test NOT EXECUTED")
        else:
            srv = _s.socket(); srv.bind(("127.0.0.1", 46555)); srv.listen(5)
            _t.Thread(target=lambda: (lambda c: (c.recv(50), c.sendall(b"y" * 120), c.close()))(srv.accept()[0]), daemon=True).start()
            c = _s.create_connection(("127.0.0.1", 46555)); c.sendall(b"x" * 40); c.recv(500); c.close()
            time.sleep(3.0)                                  # no more traffic: expiry must still happen
            mine = [f for f in live if f.dst_port == 46555]
            assert ml.status == "running" and mine and mine[0].fwd_bytes == 40 and mine[0].bwd_bytes == 120 and mine[0].source_type == "live", (ml.status, mine)
            assert ml.stop(10)
            print("live loopback capture verified (real packets)")
    except PermissionError:
        print("NOTE: live loopback test NOT EXECUTED (no permission)")
# --- Scapy start failure (fake scapy module; real Scapy is not installable offline): environmental -> immediate failure, no retry
import types
_fk = types.ModuleType("scapy"); _fa = types.ModuleType("scapy.all")
class _Boom:
    def __init__(self, **kw): raise ValueError("Interface 'bogus' not found")
_fa.AsyncSniffer = _Boom
_saved = {k: sys.modules.get(k) for k in ("scapy", "scapy.all")}
sys.modules["scapy"], sys.modules["scapy.all"] = _fk, _fa
try:
    t0 = time.time(); ms = MonitorEngine(ScapyProvider("bogus"), lambda b: None, provider_factory=lambda: ScapyProvider("bogus")); ms.start()
    while ms.alive: time.sleep(0.05)
    assert ms.status == "failed" and ms.restarts == 0 and time.time() - t0 < 3 and "bogus" in ms.error and ms.error_hint
finally:
    for k, v in _saved.items():
        sys.modules.pop(k, None) if v is None else sys.modules.__setitem__(k, v)
print("capture tests passed")
