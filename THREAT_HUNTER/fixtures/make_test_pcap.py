"""Generate fixtures/test_traffic.pcap: a small, deterministic, SYNTHETIC capture (documentation IP ranges only).
Contains benign-looking web/DNS sessions, a SYN port scan, a SYN flood and SSH brute-force-like connections.
Run:  python fixtures/make_test_pcap.py"""
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from capture.pcap import build_ethernet_frame as F, write_pcap       # noqa: E402

SYN, ACK, PSH, FIN, RST = 0x02, 0x10, 0x08, 0x01, 0x04


def session(pk, t, c, s, sp, dp, n=3, size=500):
    pk.append((t, F(c, s, sp, dp, "tcp", SYN, 0, 29200)))
    pk.append((t + .01, F(s, c, dp, sp, "tcp", SYN | ACK, 0, 28960)))
    pk.append((t + .02, F(c, s, sp, dp, "tcp", ACK, 0, 502)))
    t += .03
    for _ in range(n):
        pk.append((t, F(c, s, sp, dp, "tcp", PSH | ACK, 200, 502))); t += .03
        pk.append((t, F(s, c, dp, sp, "tcp", PSH | ACK, size, 235))); t += .03
    pk.append((t, F(c, s, sp, dp, "tcp", FIN | ACK, 0, 502)))
    pk.append((t + .01, F(s, c, dp, sp, "tcp", FIN | ACK, 0, 235)))


def main(out=ROOT / "fixtures" / "test_traffic.pcap"):
    r = random.Random(1234)
    pk, t = [], 1_700_000_000.0
    for i in range(40):
        t += r.uniform(.05, .3)
        session(pk, t, f"10.0.0.{r.randint(10, 40)}", "10.0.1.2", r.randint(33000, 60000), r.choice([80, 443]), r.randint(2, 6))
        if i % 4 == 0:
            u = r.randint(33000, 60000)
            pk.append((t, F("10.0.0.20", "10.0.1.53", u, 53, "udp", payload_len=40)))
            pk.append((t + .02, F("10.0.1.53", "10.0.0.20", 53, u, "udp", payload_len=90)))
    t += 1
    for j, port in enumerate(r.sample(range(1, 1024), 120)):                    # port scan
        pk.append((t + j * .005, F("203.0.113.50", "10.0.1.2", 40000 + j, port, "tcp", SYN, 0, 1024)))
        pk.append((t + j * .005 + .001, F("10.0.1.2", "203.0.113.50", port, 40000 + j, "tcp", RST | ACK, 0, 0)))
    t += 2
    for j in range(300):                                                         # SYN flood
        pk.append((t + j * .001, F(f"198.51.100.{r.randint(1, 250)}", "10.0.1.2", r.randint(1024, 65000), 80, "tcp", SYN, 0, 512)))
    t += 2
    for j in range(30):                                                          # SSH brute-force-like
        session(pk, t + j * .4, "203.0.113.77", "10.0.1.3", 50000 + j, 22, 1, 80)
    pk.append((t, F("10.0.0.5", "10.0.1.2", 0, 0, "icmp", payload_len=32)))      # ICMP echo
    pk.sort(key=lambda x: x[0])
    write_pcap(out, pk)
    print(f"wrote {out} with {len(pk)} packets")


if __name__ == "__main__":
    main()
