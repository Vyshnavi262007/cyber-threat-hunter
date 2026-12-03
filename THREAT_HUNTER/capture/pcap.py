"""Minimal classic-pcap and pcapng readers + a classic-pcap writer (standard library only)."""
import struct
from pathlib import Path
from typing import Iterator, Tuple

PCAP_MAGICS = {b"\xd4\xc3\xb2\xa1": ("<", 1e-6), b"\xa1\xb2\xc3\xd4": (">", 1e-6),
               b"\x4d\x3c\xb2\xa1": ("<", 1e-9), b"\xa1\xb2\x3c\x4d": (">", 1e-9)}
MAX_FRAME = 262144


class PcapFormatError(ValueError):
    pass


def read_pcap(path) -> Iterator[Tuple[float, int, bytes]]:
    """Yield (timestamp, linktype, frame_bytes). Raises PcapFormatError for unsupported/corrupt files."""
    with open(path, "rb") as f:
        head = f.read(4)
        if head == b"\x0a\x0d\x0d\x0a":
            f.seek(0)
            yield from _read_pcapng(f)
            return
        if head not in PCAP_MAGICS:
            raise PcapFormatError("Not a pcap/pcapng file (unknown magic number).")
        endian, res = PCAP_MAGICS[head]
        rest = f.read(20)
        if len(rest) < 20:
            raise PcapFormatError("Truncated pcap header.")
        linktype = struct.unpack(endian + "I", rest[16:20])[0]
        while True:
            h = f.read(16)
            if len(h) < 16:
                return
            sec, frac, incl, _orig = struct.unpack(endian + "IIII", h)
            if incl > MAX_FRAME:
                raise PcapFormatError("Corrupt pcap record length.")
            data = f.read(incl)
            if len(data) < incl:
                return
            yield sec + frac * res, linktype, data


def _read_pcapng(f):
    endian, links, resol = "<", [], []
    while True:
        h = f.read(8)
        if len(h) < 8:
            return
        btype = struct.unpack("<I", h[:4])[0]
        if btype == 0x0A0D0D0A:                      # section header: detect endianness
            peek = f.read(4)
            endian = "<" if peek == b"\x4d\x3c\x2b\x1a" else ">"
            blen = struct.unpack(endian + "I", h[4:8])[0]
            f.read(blen - 12)
            links, resol = [], []
            continue
        btype, blen = struct.unpack(endian + "II", h)
        if blen < 12 or blen > MAX_FRAME + 1024:
            raise PcapFormatError("Corrupt pcapng block.")
        body = f.read(blen - 8)
        if len(body) < blen - 8:
            return
        body = body[:-4]
        if btype == 1:                               # interface description
            links.append(struct.unpack(endian + "H", body[:2])[0])
            res = 1e-6
            opts = body[8:]
            while len(opts) >= 4:
                code, olen = struct.unpack(endian + "HH", opts[:4])
                if code == 0:
                    break
                if code == 9 and olen >= 1:
                    v = opts[4]
                    res = 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0 ** -v
                opts = opts[4 + ((olen + 3) & ~3):]
            resol.append(res)
        elif btype == 6:                             # enhanced packet block
            ifid, th, tl, cap, _orig = struct.unpack(endian + "IIIII", body[:20])
            data = body[20:20 + cap]
            yield ((th << 32) | tl) * (resol[ifid] if ifid < len(resol) else 1e-6), \
                  (links[ifid] if ifid < len(links) else 1), data
        elif btype == 3 and links:                   # simple packet block
            olen = struct.unpack(endian + "I", body[:4])[0]
            yield 0.0, links[0], body[4:4 + olen]


def write_pcap(path, packets, linktype=1):
    """packets: iterable of (timestamp, frame_bytes). Writes classic little-endian microsecond pcap."""
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype))
        for ts, data in packets:
            sec = int(ts)
            f.write(struct.pack("<IIII", sec, int(round((ts - sec) * 1e6)), len(data), len(data)))
            f.write(data)


def build_ethernet_frame(src_ip, dst_ip, sport, dport, proto="tcp", flags=0x10, payload_len=0, window=8192):
    """Build a synthetic Ethernet+IPv4+TCP/UDP/ICMP frame (zero-filled payload) for tests and fixtures."""
    import socket as s
    payload = b"\x00" * payload_len
    if proto == "tcp":
        l4 = struct.pack("!HHIIBBHHH", sport, dport, 1, 1, 5 << 4, flags, window, 0, 0) + payload
        pnum = 6
    elif proto == "udp":
        l4 = struct.pack("!HHHH", sport, dport, 8 + payload_len, 0) + payload
        pnum = 17
    else:
        l4 = struct.pack("!BBHHH", 8, 0, 0, 1, 1) + payload
        pnum = 1
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 0, 0, 64, pnum, 0,
                     s.inet_aton(src_ip), s.inet_aton(dst_ip))
    return b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00" + ip + l4
