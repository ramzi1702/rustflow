#!/usr/bin/env python3
"""Generate the synthetic sample captures in samples/ (Python standard library only).

    python3 scripts/make_samples.py

- samples/http.pcap     : one HTTP exchange over TCP (handshake, GET, response, close), 9 packets
- samples/mixed.pcapng  : ARP request and reply, ICMP echo, DNS query and response, 6 packets

All addresses are documentation or private ranges; no real traffic is included.
"""
import struct
from pathlib import Path

CLIENT_MAC = bytes.fromhex("020000000001")
SERVER_MAC = bytes.fromhex("020000000002")
BROADCAST = b"\xff" * 6
CLIENT_IP = bytes([192, 168, 1, 10])
SERVER_IP = bytes([203, 0, 113, 80])   # TEST-NET-3
DNS_IP = bytes([192, 168, 1, 1])


def csum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def eth(dst, src, ethertype, payload):
    return dst + src + struct.pack("!H", ethertype) + payload


def ipv4(src, dst, proto, payload, ident=1):
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident, 0x4000, 64, proto, 0, src, dst)
    hdr = hdr[:10] + struct.pack("!H", csum(hdr)) + hdr[12:]
    return hdr + payload


def tcp(src, dst, sport, dport, seq, ack, flags, payload=b""):
    hdr = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 64240, 0, 0)
    pseudo = src + dst + struct.pack("!BBH", 0, 6, len(hdr) + len(payload))
    c = csum(pseudo + hdr + payload)
    return hdr[:16] + struct.pack("!H", c) + hdr[18:] + payload


def udp(src, dst, sport, dport, payload):
    hdr = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    pseudo = src + dst + struct.pack("!BBH", 0, 17, len(hdr) + len(payload))
    c = csum(pseudo + hdr + payload) or 0xFFFF
    return hdr[:6] + struct.pack("!H", c) + payload


def icmp_echo(kind, ident, seq, payload=b"rustflow-ping"):
    hdr = struct.pack("!BBHHH", kind, 0, 0, ident, seq)
    c = csum(hdr + payload)
    return hdr[:2] + struct.pack("!H", c) + hdr[4:] + payload


def arp(op, sha, spa, tha, tpa):
    return struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, op, sha, spa, tha, tpa)


def dns(ident, flags, answer=False):
    qname = b"\x07example\x03com\x00"
    body = struct.pack("!HHHHHH", ident, flags, 1, 1 if answer else 0, 0, 0) + qname + struct.pack("!HH", 1, 1)
    if answer:
        body += b"\xc0\x0c" + struct.pack("!HHIH4s", 1, 1, 300, 4, SERVER_IP)
    return body


def http_frames():
    c, s = 51000, 80
    req = b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: rustflow-sample\r\n\r\n"
    resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 27\r\n\r\n<h1>RustFlow sample</h1>\r\n\r\n"
    SYN, ACK, PSH, FIN = 0x02, 0x10, 0x08, 0x01
    cs, ss = 1000, 5000
    up = lambda *a, **k: eth(SERVER_MAC, CLIENT_MAC, 0x0800, ipv4(CLIENT_IP, SERVER_IP, 6, tcp(CLIENT_IP, SERVER_IP, c, s, *a, **k)))
    down = lambda *a, **k: eth(CLIENT_MAC, SERVER_MAC, 0x0800, ipv4(SERVER_IP, CLIENT_IP, 6, tcp(SERVER_IP, CLIENT_IP, s, c, *a, **k)))
    return [
        up(cs, 0, SYN),
        down(ss, cs + 1, SYN | ACK),
        up(cs + 1, ss + 1, ACK),
        up(cs + 1, ss + 1, PSH | ACK, req),
        down(ss + 1, cs + 1 + len(req), ACK),
        down(ss + 1, cs + 1 + len(req), PSH | ACK, resp),
        up(cs + 1 + len(req), ss + 1 + len(resp), FIN | ACK),
        down(ss + 1 + len(resp), cs + 2 + len(req), FIN | ACK),
        up(cs + 2 + len(req), ss + 2 + len(resp), ACK),
    ]


def mixed_frames():
    return [
        eth(BROADCAST, CLIENT_MAC, 0x0806, arp(1, CLIENT_MAC, CLIENT_IP, b"\0" * 6, DNS_IP)),
        eth(CLIENT_MAC, SERVER_MAC, 0x0806, arp(2, SERVER_MAC, DNS_IP, CLIENT_MAC, CLIENT_IP)),
        eth(SERVER_MAC, CLIENT_MAC, 0x0800, ipv4(CLIENT_IP, DNS_IP, 1, icmp_echo(8, 0x1234, 1))),
        eth(CLIENT_MAC, SERVER_MAC, 0x0800, ipv4(DNS_IP, CLIENT_IP, 1, icmp_echo(0, 0x1234, 1))),
        eth(SERVER_MAC, CLIENT_MAC, 0x0800, ipv4(CLIENT_IP, DNS_IP, 17, udp(CLIENT_IP, DNS_IP, 53000, 53, dns(0xBEEF, 0x0100)))),
        eth(CLIENT_MAC, SERVER_MAC, 0x0800, ipv4(DNS_IP, CLIENT_IP, 17, udp(DNS_IP, CLIENT_IP, 53, 53000, dns(0xBEEF, 0x8180, True)))),
    ]


BASE_TS = 1_767_225_600  # 2026-01-01 00:00:00 UTC


def write_pcap(path, frames, step_us=12_000):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for i, f in enumerate(frames):
        t = i * step_us
        out += struct.pack("<IIII", BASE_TS + t // 1_000_000, t % 1_000_000, len(f), len(f)) + f
    path.write_bytes(out)


def block(btype, body):
    body += b"\0" * (-len(body) % 4)
    total = 12 + len(body)
    return struct.pack("<II", btype, total) + body + struct.pack("<I", total)


def write_pcapng(path, frames, step_us=50_000):
    out = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    out += block(0x00000001, struct.pack("<HHI", 1, 0, 65535))  # Ethernet, default microsecond resolution
    for i, f in enumerate(frames):
        ts = BASE_TS * 1_000_000 + i * step_us
        out += block(0x00000006, struct.pack("<IIIII", 0, ts >> 32, ts & 0xFFFFFFFF, len(f), len(f)) + f)
    path.write_bytes(out)


if __name__ == "__main__":
    out = Path(__file__).resolve().parent.parent / "samples"
    out.mkdir(exist_ok=True)
    write_pcap(out / "http.pcap", http_frames())
    write_pcapng(out / "mixed.pcapng", mixed_frames())
    print(f"wrote {out / 'http.pcap'} and {out / 'mixed.pcapng'}")
