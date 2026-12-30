#!/usr/bin/env python3
"""Generates a deterministic adversarial PCAP exercising all 10 PCAP-SEC rules and dissectors."""
import struct, sys

def eth_ipv4_udp(src, dst, sp, dp, payload):
    eth = b"\x11" * 12 + struct.pack("!H", 0x0800)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28 + len(payload), 1, 0, 64, 17, 0, src, dst)
    udp = struct.pack("!HHHH", sp, dp, 8 + len(payload), 0)
    return eth + ip + udp + payload

def eth_ipv4_tcp(src, dst, sp, dp, flags, payload=b""):
    eth = b"\x22" * 12 + struct.pack("!H", 0x0800)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40 + len(payload), 1, 0, 64, 6, 0, src, dst)
    tcp = struct.pack("!HHIIBBHHH", sp, dp, 1, 0, 0x50, flags, 8192, 0, 0)
    return eth + ip + tcp + payload

def eth_ipv4_icmp(src, dst, payload):
    eth = b"\x33" * 12 + struct.pack("!H", 0x0800)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28 + len(payload), 1, 0, 64, 1, 0, src, dst)
    icmp = struct.pack("!BBHHH", 8, 0, 0, 1, 1)
    return eth + ip + icmp + payload

def arp_reply(mac, ip):
    return b"\xff" * 6 + mac + struct.pack("!H", 0x0806) + struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2) + mac + ip + b"\x00" * 6 + b"\x0a\x00\x00\x02"

def main(out_path):
    pkts = []
    # DNS loop + DNS tunnel
    dns_loop = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\xc0\x0c\x00\x01\x00\x01"
    pkts.append((1700000001, eth_ipv4_udp(b"\x0a\x00\x00\x02", b"\x08\x08\x08\x08", 53000, 53, dns_loop)))
    sub = b"a8F9k2L0mQz4P7xR1vB6nT3cW5yJ8dH2"
    dns_tun = b"\xaa\xbb\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + bytes([len(sub)]) + sub + b"\x04evil\x03com\x00\x00\x10\x00\x01"
    pkts.append((1700000002, eth_ipv4_udp(b"\x0a\x00\x00\x02", b"\x08\x08\x08\x08", 53001, 53, dns_tun)))
    # TLS 1.3 ClientHello with SNI & ALPN
    sni = b"api.example.com"
    ext_sni = struct.pack("!HHH", 0, 5 + len(sni), 3 + len(sni)) + b"\x00" + struct.pack("!H", len(sni)) + sni
    ext_alpn = struct.pack("!HHH", 0x10, 5, 3) + b"\x02h2"
    ext_ver = struct.pack("!HHBH", 0x2b, 3, 2, 0x0304)
    exts = ext_sni + ext_alpn + ext_ver
    body = struct.pack("!H", 0x0303) + bytes(range(32)) + b"\x00" + struct.pack("!HHH", 4, 0x1301, 0x1302) + b"\x01\x00" + struct.pack("!H", len(exts)) + exts
    ch = struct.pack("!BHHB", 0x16, 0x0301, 4 + len(body), 1) + len(body).to_bytes(3, "big") + body
    pkts.append((1700000003, eth_ipv4_tcp(b"\x0a\x00\x00\x05", b"\x5d\xb8\xd8\x22", 49152, 443, 0x18, ch)))
    # HTTP cleartext cred + curl to raw IP
    req = b"GET /admin?token=SECRET123 HTTP/1.1\r\nHost: 198.51.100.7\r\nUser-Agent: curl/8.5.0\r\nAuthorization: Basic dXNlcjpwYXNz\r\n\r\n"
    pkts.append((1700000004, eth_ipv4_tcp(b"\x0a\x00\x00\x09", b"\xc6\x33\x64\x07", 51234, 80, 0x18, req)))
    # ARP spoof
    pkts.append((1700000005, arp_reply(b"\x00\x11\x22\x33\x44\x55", b"\x0a\x00\x00\x01")))
    pkts.append((1700000006, arp_reply(b"\xaa\xbb\xcc\xdd\xee\xff", b"\x0a\x00\x00\x01")))
    # Oversized ICMP
    pkts.append((1700000007, eth_ipv4_icmp(b"\x0a\x00\x00\x02", b"\x08\x08\x08\x08", b"Z" * 160)))
    # Beacon flow (6 packets every 5s)
    for i in range(6):
        pkts.append((1700000010 + i * 5, eth_ipv4_tcp(b"\x0a\x00\x00\x03", b"\xcb\x00\x71\x05", 40000, 8443, 0x18, b"ping")))
    # SYN port scan (12 ports)
    for p in range(100, 112):
        pkts.append((1700000050, eth_ipv4_tcp(b"\x0a\x00\x00\x32", b"\x0a\x00\x00\x3c", 50000 + p, p, 0x02)))

    with open(out_path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, raw in pkts:
            f.write(struct.pack("<IIII", ts, 0, len(raw), len(raw)))
            f.write(raw)

if __name__ == "__main__":
    main(sys.argv[1])
