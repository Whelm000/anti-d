#!/usr/bin/env python3
"""Minimal pcap reader and writer, standard library only.

Supports the four libpcap magic numbers (microsecond and nanosecond, both byte
orders) and Ethernet / 802.1Q / IPv4 / TCP / UDP. That covers everything the
testbed produces: containerlab veths, no IP options in our traffic, no IPv6.

A packet is a dict:
    {"ts": float seconds, "src": "10.20.10.11", "dst": "10.20.100.10",
     "sport": 40001, "dport": 8080, "proto": "tcp", "flags": "S",
     "length": 74}

Non-IP frames parsable packets with proto "other" so callers can count them.
"""

import struct

_ETH_IPV4 = 0x0800
_ETH_VLAN = 0x8100


def _magic(header):
    raw = header[:4]
    for endian in ("<", ">"):
        m = struct.unpack(endian + "I", raw)[0]
        if m in (0xA1B2C3D4, 0xA1B23C4D):
            return endian, (1e9 if m == 0xA1B23C4D else 1e6)
    raise ValueError("not a pcap file")


def _flags(flag_byte):
    names = []
    for bit, name in ((0x02, "S"), (0x10, "A"), (0x01, "F"), (0x04, "R"), (0x08, "P")):
        if flag_byte & bit:
            names.append(name)
    return "".join(names)


def parse_frame(data):
    if len(data) < 14:
        return None
    ethertype = struct.unpack("!H", data[12:14])[0]
    off = 14
    while ethertype == _ETH_VLAN and len(data) >= off + 4:
        ethertype = struct.unpack("!H", data[off + 2:off + 4])[0]
        off += 4
    if ethertype != _ETH_IPV4 or len(data) < off + 20:
        return {"proto": "other", "length": len(data)}
    ihl = (data[off] & 0x0F) * 4
    proto = data[off + 9]
    src = ".".join(str(b) for b in data[off + 12:off + 16])
    dst = ".".join(str(b) for b in data[off + 16:off + 20])
    pkt = {"src": src, "dst": dst, "sport": 0, "dport": 0, "proto": "other",
           "flags": "", "length": len(data)}
    l4 = off + ihl
    if proto == 6 and len(data) >= l4 + 14:
        pkt["proto"] = "tcp"
        pkt["sport"], pkt["dport"] = struct.unpack("!HH", data[l4:l4 + 4])
        pkt["flags"] = _flags(data[l4 + 13])
    elif proto == 17 and len(data) >= l4 + 8:
        pkt["proto"] = "udp"
        pkt["sport"], pkt["dport"] = struct.unpack("!HH", data[l4:l4 + 4])
    return pkt


def read_packets(path):
    """Yield parsed packets in capture order."""
    with open(path, "rb") as f:
        gh = f.read(24)
        if len(gh) < 24:
            raise ValueError("truncated pcap header: %s" % path)
        endian, scale = _magic(gh)
        linktype = struct.unpack(endian + "I", gh[20:24])[0]
        if linktype != 1:
            raise ValueError("unsupported linktype %d (only Ethernet)" % linktype)
        while True:
            ph = f.read(16)
            if len(ph) < 16:
                return
            ts_sec, ts_frac, incl, _orig = struct.unpack(endian + "IIII", ph)
            data = f.read(incl)
            if len(data) < incl:
                return
            pkt = parse_frame(data)
            if pkt is None:
                continue
            pkt["ts"] = ts_sec + ts_frac / scale
            yield pkt


def read_frames(path):
    """Yield (ts, raw_frame) without parsing, for resampling and rewriting."""
    with open(path, "rb") as f:
        gh = f.read(24)
        endian, scale = _magic(gh)
        while True:
            ph = f.read(16)
            if len(ph) < 16:
                return
            ts_sec, ts_frac, incl, _orig = struct.unpack(endian + "IIII", ph)
            data = f.read(incl)
            if len(data) < incl:
                return
            yield ts_sec + ts_frac / scale, data


def write_pcap(path, frames, nsec=False):
    """Write (ts, raw_ethernet_bytes) pairs. Used by tests and replay stubs."""
    with open(path, "wb") as f:
        magic = 0xA1B23C4D if nsec else 0xA1B2C3D4
        f.write(struct.pack("<IHHiIII", magic, 2, 4, 0, 0, 65535, 1))
        for ts, data in frames:
            sec = int(ts)
            frac = int(round((ts - sec) * (1e9 if nsec else 1e6)))
            f.write(struct.pack("<IIII", sec, frac, len(data), len(data)))
            f.write(data)


def ethernet_ipv4_tcp(src, dst, sport, dport, flags=0x02, payload=b""):
    """Build a frame for tests. Addresses are dotted strings."""
    def ip_bytes(a):
        return bytes(int(x) for x in a.split("."))

    tcp = struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 5 << 4, flags, 8192, 0, 0) + payload
    total = 20 + len(tcp)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0, 0, 64, 6, 0,
                     ip_bytes(src), ip_bytes(dst)) + tcp
    eth = b"\x02" * 6 + b"\x04" * 6 + struct.pack("!H", _ETH_IPV4)
    return eth + ip
