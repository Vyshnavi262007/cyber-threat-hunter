"""
Capture providers. All implement CaptureProvider.packets(stop_event) -> iterator of PacketRecord, so the
detection pipeline never depends on a specific capture technology.

  PcapFileProvider        - replays a .pcap/.pcapng file (stdlib only). source_type = "pcap_replay"
  LinuxRawSocketProvider  - AF_PACKET live capture on Linux (stdlib only; needs root or CAP_NET_RAW)
  ScapyProvider           - live capture via Scapy: Npcap on Windows, libpcap on Linux/macOS (needs admin/root)
  SyntheticProvider       - generated benign/suspicious metadata for local TEST mode. source_type = "synthetic_test"
                            It is NEVER live traffic and every record derived from it is labelled as such.
"""
import os
import platform
import queue
import random
import socket
import struct
import sys
import threading
import time
from typing import Dict, Iterator, List, Optional

from .packets import (ACK, FIN, LINKTYPE_ETHERNET, LINKTYPE_NULL, PROTO_ICMP, PROTO_TCP, PROTO_UDP, PSH, RST, SYN,
                      PacketRecord, parse_frame)
from .pcap import PcapFormatError, read_pcap

NPCAP_HELP = ("Npcap is not installed or not usable. Install it from https://npcap.com (tick 'Install Npcap in "
              "WinPcap API-compatible Mode'), reboot the terminal, and start the backend from an Administrator "
              "Command Prompt (see README: 'Real-time monitoring').")
PRIV_HELP = ("Packet capture needs elevated privileges: run the backend as Administrator (Windows) or as root / with "
             "CAP_NET_RAW (Linux: sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f $(which python3))).")


class CaptureUnavailable(RuntimeError):
    """Capture cannot start for an environmental reason (missing driver, missing privilege, bad interface)."""

    def __init__(self, message, hint=""):
        super().__init__(message)
        self.hint = hint


def is_admin() -> bool:
    try:
        if os.name == "nt":
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def _npcap_installed() -> bool:
    if os.name != "nt":
        return False
    root = os.environ.get("SystemRoot", r"C:\Windows")
    return any(os.path.exists(os.path.join(root, "System32", p)) for p in ("Npcap\\wpcap.dll", "wpcap.dll"))


def capabilities() -> Dict:
    """What this machine can do - shown in the dashboard so problems are explained, not hidden."""
    try:
        import scapy  # noqa: F401
        scapy_ok = True
    except Exception:
        scapy_ok = False
    raw = hasattr(socket, "AF_PACKET")
    system = platform.system()
    live_ok = (scapy_ok and (system != "Windows" or _npcap_installed())) or raw
    notes = []
    if system == "Windows":
        if not scapy_ok:
            notes.append("Scapy is not installed (pip install scapy).")
        if not _npcap_installed():
            notes.append(NPCAP_HELP)
    elif not raw and not scapy_ok:
        notes.append("Install scapy (pip install scapy) for live capture on this OS.")
    if live_ok and not is_admin():
        notes.append(PRIV_HELP)
    return {"os": system, "scapy_installed": scapy_ok, "npcap_installed": _npcap_installed() if system == "Windows" else None,
            "linux_raw_socket_available": raw, "is_admin": is_admin(), "live_capture_possible": live_ok,
            "notes": notes}


def list_interfaces() -> List[Dict]:
    out: List[Dict] = []
    try:
        from scapy.all import conf  # type: ignore
        for i in list(conf.ifaces.values()):
            out.append({"id": getattr(i, "network_name", None) or i.name, "name": i.name,
                        "description": getattr(i, "description", "") or "", "ip": getattr(i, "ip", "") or "",
                        "provider": "scapy"})
    except Exception:
        pass
    if not out and hasattr(socket, "if_nameindex"):
        for _idx, name in socket.if_nameindex():
            out.append({"id": name, "name": name, "description": "", "ip": "",
                        "provider": "linux_raw_socket" if hasattr(socket, "AF_PACKET") else "none"})
    return out


class CaptureProvider:
    name = "base"
    source_type = "live"
    uses_stream_time = False         # True when packet timestamps (not wall clock) drive flow expiry

    def __init__(self):
        self.frames_total = 0
        self.frames_malformed = 0

    def packets(self, stop: threading.Event) -> Iterator[Optional[PacketRecord]]:   # may yield None as an idle tick
        raise NotImplementedError

    def close(self):
        pass


class PcapFileProvider(CaptureProvider):
    name, source_type, uses_stream_time = "pcap_file", "pcap_replay", True

    def __init__(self, path, realtime=False, max_packets=5_000_000):
        super().__init__()
        self.path, self.realtime, self.max_packets = path, realtime, max_packets

    def packets(self, stop):
        prev = None
        try:
            for n, (ts, link, data) in enumerate(read_pcap(self.path)):
                if stop.is_set() or n >= self.max_packets:
                    return
                self.frames_total += 1
                rec = parse_frame(data, ts, link)
                if rec is None:
                    self.frames_malformed += 1
                    continue
                if self.realtime and prev is not None:
                    time.sleep(min(max(ts - prev, 0), 0.5))
                prev = ts
                yield rec
        except (PcapFormatError, OSError) as e:
            raise CaptureUnavailable(f"Cannot read capture file: {e}")


class LinuxRawSocketProvider(CaptureProvider):
    name = "linux_raw_socket"

    def __init__(self, interface):
        super().__init__()
        self.interface, self.sock = interface, None

    def packets(self, stop):
        if not hasattr(socket, "AF_PACKET"):
            raise CaptureUnavailable("AF_PACKET raw sockets are only available on Linux.", "Use the Scapy provider.")
        try:
            self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
            self.sock.bind((self.interface, 0))
            self.sock.settimeout(0.5)
        except PermissionError as e:
            raise CaptureUnavailable("Permission denied opening a raw socket.", PRIV_HELP) from e
        except OSError as e:
            raise CaptureUnavailable(f"Cannot open interface '{self.interface}': {e}", "Check the interface name.") from e
        is_lo = self.interface == "lo"
        try:
            while not stop.is_set():
                try:
                    data, addr = self.sock.recvfrom(65535)
                except socket.timeout:
                    yield None                    # idle tick: lets the engine expire flows while the wire is quiet
                    continue
                if is_lo and addr[2] == socket.PACKET_OUTGOING:     # loopback delivers each frame twice
                    continue
                self.frames_total += 1
                rec = parse_frame(data, time.time(), LINKTYPE_ETHERNET)
                if rec is None:
                    self.frames_malformed += 1
                    continue
                yield rec
        finally:
            self.close()

    def close(self):
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None


class ScapyProvider(CaptureProvider):
    name = "scapy"

    def __init__(self, interface, bpf_filter=None):
        super().__init__()
        self.interface, self.bpf = interface, bpf_filter
        self._q: "queue.Queue" = queue.Queue(maxsize=50_000)
        self._sniffer = None
        self.dropped = 0

    def _on_packet(self, pkt):
        try:
            link = LINKTYPE_ETHERNET
            try:
                from scapy.layers.l2 import Loopback
                if isinstance(pkt, Loopback):
                    link = LINKTYPE_NULL
            except Exception:
                pass
            self._q.put_nowait((float(pkt.time), link, bytes(pkt)))
        except queue.Full:
            self.dropped += 1
        except Exception:
            self.frames_malformed += 1

    def packets(self, stop):
        try: 
            from scapy.all import AsyncSniffer  # type: ignore
        except ImportError as e:
            raise CaptureUnavailable("Scapy is not installed.", "pip install scapy  (Windows also needs Npcap).") from e
        try:
            self._sniffer = AsyncSniffer(iface=self.interface, prn=self._on_packet, store=False, filter=self.bpf)
            self._sniffer.start()
            time.sleep(0.4)
            thread = getattr(self._sniffer, "thread", None)
            if thread is not None and not thread.is_alive() and not self._q.qsize():
                err = getattr(self._sniffer, "exception", None)
                raise RuntimeError(str(err) if err else "sniffer stopped immediately")
        except PermissionError as e:
            raise CaptureUnavailable("Permission denied starting capture.", PRIV_HELP) from e
        except (RuntimeError, OSError) as e:
            msg = str(e).lower()
            if "winpcap" in msg or "npcap" in msg or "wpcap" in msg or "layer 2" in msg:
                raise CaptureUnavailable("Npcap/WinPcap not available to Scapy.", NPCAP_HELP) from e
            if "permission" in msg or "not permitted" in msg or "access" in msg:
                raise CaptureUnavailable("Capture permission denied.", PRIV_HELP) from e
            raise CaptureUnavailable(f"Cannot start capture on '{self.interface}': {e}", "Check the interface name.") from e
        except CaptureUnavailable:
            raise
        except Exception as e:                # e.g. Scapy raising ValueError/Scapy_Exception for an unknown interface: environmental, no retry
            raise CaptureUnavailable(f"Cannot start capture on '{self.interface}': {type(e).__name__}: {e}",
                                     "Check the interface name (the dashboard lists valid ones) and that Npcap/libpcap is installed.") from e
        try:
            while not stop.is_set():
                try:
                    ts, link, data = self._q.get(timeout=0.5)
                except queue.Empty:
                    yield None                    # idle tick
                    continue
                self.frames_total += 1
                rec = parse_frame(data, ts, link)
                if rec is None:
                    self.frames_malformed += 1
                    continue
                yield rec
        finally:
            self.close()

    def close(self):
        if self._sniffer is not None:
            try:
                self._sniffer.stop()
            except Exception:
                pass
            self._sniffer = None


class SyntheticProvider(CaptureProvider):
    """Generated header metadata for LOCAL TEST MODE. Never presented as live traffic (source_type=synthetic_test)."""
    name, source_type, uses_stream_time = "synthetic_test", "synthetic_test", True

    def __init__(self, scenario="mixed", duration_flows=60, seed=7, realtime=False):
        super().__init__()
        self.scenario, self.n, self.rng, self.realtime = scenario, duration_flows, random.Random(seed), realtime

    def _tcp_session(self, t, src, dst, sport, dport, n_data=4, size=600):
        r = self.rng
        P = PacketRecord
        pk = [P(t, src, dst, sport, dport, 6, 60, 0, SYN, 29200),
              P(t + .01, dst, src, dport, sport, 6, 60, 0, SYN | ACK, 28960),
              P(t + .02, src, dst, sport, dport, 6, 52, 0, ACK, 502)]
        tt = t + .03
        for _ in range(n_data):
            pk.append(P(tt, src, dst, sport, dport, 6, 52 + 200, 200, PSH | ACK, 502)); tt += r.uniform(.01, .08)
            pk.append(P(tt, dst, src, dport, sport, 6, 52 + size, size, PSH | ACK, 235)); tt += r.uniform(.01, .08)
        pk.append(P(tt, src, dst, sport, dport, 6, 52, 0, FIN | ACK, 502))
        pk.append(P(tt + .01, dst, src, dport, sport, 6, 52, 0, FIN | ACK, 235))
        return pk

    def _generate(self):
        r = self.rng
        t = time.time() - 600
        pk: List[PacketRecord] = []
        for i in range(self.n):                                          # benign-looking sessions
            c, s = f"10.0.0.{r.randint(10, 60)}", f"10.0.1.{r.randint(2, 5)}"
            t += r.uniform(.05, .4)
            pk += self._tcp_session(t, c, s, r.randint(33000, 60000), r.choice([80, 443, 443, 8080]), r.randint(2, 8))
            if i % 3 == 0:
                u = r.randint(33000, 60000)
                pk += [PacketRecord(t, c, "10.0.1.53", u, 53, 17, 70, 42), PacketRecord(t + .02, "10.0.1.53", c, 53, u, 17, 120, 92)]
        if self.scenario in ("mixed", "scan"):                           # port scan (documentation address range)
            a, victim, t0 = "203.0.113.50", "10.0.1.2", t + 1
            for j, port in enumerate(r.sample(range(1, 1024), 150)):
                sp = 40000 + j
                pk.append(PacketRecord(t0 + j * .004, a, victim, sp, port, 6, 44, 0, SYN, 1024))
                pk.append(PacketRecord(t0 + j * .004 + .001, victim, a, port, sp, 6, 40, 0, RST | ACK, 0))
        if self.scenario in ("mixed", "flood"):                          # SYN flood from rotating sources
            for j in range(400):
                pk.append(PacketRecord(t + 2 + j * .0008, f"198.51.100.{r.randint(1, 250)}", "10.0.1.2",
                                       r.randint(1024, 65000), 80, 6, 44, 0, SYN, 512))
        if self.scenario in ("mixed", "bruteforce"):                     # repeated short SSH connections
            for j in range(40):
                pk += self._tcp_session(t + 3 + j * .3, "203.0.113.77", "10.0.1.3", 50000 + j, 22, 1, 80)
        pk.sort(key=lambda p: p.ts)
        return pk

    def packets(self, stop):
        prev = None
        for p in self._generate():
            if stop.is_set():
                return
            self.frames_total += 1
            if self.realtime and prev is not None:
                time.sleep(min(max(p.ts - prev, 0), 0.05))
            prev = p.ts
            yield p


def get_provider(kind: str, **kw) -> CaptureProvider:
    kind = (kind or "").lower()
    if kind == "pcap_file":
        return PcapFileProvider(kw["path"], realtime=kw.get("realtime", False))
    if kind == "synthetic_test":
        return SyntheticProvider(kw.get("scenario", "mixed"), kw.get("duration_flows", 60), kw.get("seed", 7), kw.get("realtime", True))
    if kind == "linux_raw_socket":
        return LinuxRawSocketProvider(kw["interface"])
    if kind == "scapy":
        return ScapyProvider(kw["interface"], kw.get("bpf_filter"))
    if kind == "auto_live":                       # prefer Scapy (works on Windows/Npcap), else Linux raw socket
        try:
            import scapy  # noqa: F401
            return ScapyProvider(kw["interface"], kw.get("bpf_filter"))
        except ImportError:
            return LinuxRawSocketProvider(kw["interface"])
    raise ValueError(f"Unknown capture provider '{kind}'.")
