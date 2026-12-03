"""
Packet header parsing (standard library only).

PRIVACY: only header metadata and the payload *length* are kept. Payload bytes are never stored, logged or
returned - the raw frame is discarded as soon as the headers are parsed. Encrypted (TLS) payloads cannot be
inspected without authorised decryption and this module makes no attempt to do so.
"""
import socket
import struct
from dataclasses import dataclass
from typing import Optional

LINKTYPE_NULL, LINKTYPE_ETHERNET, LINKTYPE_RAW, LINKTYPE_LINUX_SLL = 0, 1, 101, 113
PROTO_ICMP, PROTO_TCP, PROTO_UDP, PROTO_ICMP6 = 1, 6, 17, 58
FIN, SYN, RST, PSH, ACK, URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20


@dataclass(frozen=True)
class PacketRecord:
    ts: float                  # capture timestamp (seconds since epoch)
    src_ip: str
    dst_ip: str
    src_port: int              # 0 for ICMP
    dst_port: int              # 0 for ICMP
    protocol: int              # IANA number: 1 ICMP, 6 TCP, 17 UDP, 58 ICMPv6
    wire_len: int              # IP total length (headers + payload)
    payload_len: int           # transport payload length only
    tcp_flags: int = 0
    tcp_window: int = -1       # -1 when not TCP
    icmp_type: int = -1


def _ip4(b):
    return socket.inet_ntop(socket.AF_INET, b)


def _ip6(b):
    return socket.inet_ntop(socket.AF_INET6, b)


def parse_frame(data: bytes, ts: float, linktype: int = LINKTYPE_ETHERNET) -> Optional[PacketRecord]:
    """Parse one captured frame. Returns None for non-IP, truncated or malformed frames (never raises)."""
    try:
        off, ethertype = 0, None
        if linktype == LINKTYPE_ETHERNET:
            if len(data) < 14:
                return None
            ethertype = struct.unpack("!H", data[12:14])[0]
            off = 14
            while ethertype in (0x8100, 0x88A8) and len(data) >= off + 4:     # VLAN tags
                ethertype = struct.unpack("!H", data[off + 2:off + 4])[0]
                off += 4
        elif linktype == LINKTYPE_LINUX_SLL:
            if len(data) < 16:
                return None
            ethertype = struct.unpack("!H", data[14:16])[0]
            off = 16
        elif linktype == LINKTYPE_NULL:
            if len(data) < 4:
                return None
            fam = struct.unpack("<I", data[:4])[0]
            ethertype = 0x0800 if fam == 2 else 0x86DD if fam in (24, 28, 30) else None
            off = 4
        elif linktype == LINKTYPE_RAW:
            ethertype = 0x0800 if (data[0] >> 4) == 4 else 0x86DD if (data[0] >> 4) == 6 else None
        else:
            return None
        if ethertype == 0x0800:
            return _parse_ipv4(data, off, ts)
        if ethertype == 0x86DD:
            return _parse_ipv6(data, off, ts)
        return None
    except (struct.error, IndexError, ValueError, OSError):
        return None


def _parse_ipv4(d, off, ts):
    if len(d) < off + 20:
        return None
    ver_ihl = d[off]
    if ver_ihl >> 4 != 4:
        return None
    ihl = (ver_ihl & 0x0F) * 4
    total = struct.unpack("!H", d[off + 2:off + 4])[0]
    if ihl < 20 or total < ihl or len(d) < off + ihl:
        return None
    frag = struct.unpack("!H", d[off + 6:off + 8])[0]
    if frag & 0x1FFF:                       # non-first fragment: no transport header present
        return None
    proto = d[off + 9]
    src, dst = _ip4(d[off + 12:off + 16]), _ip4(d[off + 16:off + 20])
    return _transport(d, off + ihl, min(off + total, len(d)), total, proto, src, dst, ts)


def _parse_ipv6(d, off, ts):
    if len(d) < off + 40:
        return None
    plen = struct.unpack("!H", d[off + 4:off + 6])[0]
    nxt = d[off + 6]
    src, dst = _ip6(d[off + 8:off + 24]), _ip6(d[off + 24:off + 40])
    pos = off + 40
    for _ in range(6):                      # skip a few simple extension headers
        if nxt in (0, 43, 60):
            if len(d) < pos + 8:
                return None
            nxt, hl = d[pos], (d[pos + 1] + 1) * 8
            pos += hl
        else:
            break
    return _transport(d, pos, min(off + 40 + plen, len(d)), plen + 40, nxt, src, dst, ts)


def _transport(d, pos, end, wire_len, proto, src, dst, ts):
    if proto == PROTO_TCP:
        if end < pos + 20 or len(d) < pos + 20:
            return None
        sp, dp = struct.unpack("!HH", d[pos:pos + 4])
        doff = (d[pos + 12] >> 4) * 4
        flags = d[pos + 13]
        win = struct.unpack("!H", d[pos + 14:pos + 16])[0]
        if doff < 20:
            return None
        return PacketRecord(ts, src, dst, sp, dp, PROTO_TCP, wire_len, max(0, end - pos - doff), flags, win)
    if proto == PROTO_UDP:
        if len(d) < pos + 8:
            return None
        sp, dp, ulen = struct.unpack("!HHH", d[pos:pos + 6])
        return PacketRecord(ts, src, dst, sp, dp, PROTO_UDP, wire_len, max(0, min(ulen, end - pos) - 8))
    if proto in (PROTO_ICMP, PROTO_ICMP6):
        if len(d) < pos + 4:
            return None
        return PacketRecord(ts, src, dst, 0, 0, proto, wire_len, max(0, end - pos - 8), icmp_type=d[pos])
    return None
