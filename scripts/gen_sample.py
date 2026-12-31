#!/usr/bin/env python3
"""Generate a minimal Ethernet+IPv4+TCP synthetic PCAP file for offline testing."""
import struct
import sys

out = sys.argv[1] if len(sys.argv) > 1 else "/tmp/sample.pcap"
buf = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
frame = (
    b"\x00" * 12 + b"\x08\x00"
    + b"\x45\x00\x00\x28\x00\x01\x00\x00\x40\x06\x00\x00"
    + b"\x0a\x00\x00\x01\x0a\x00\x00\x02"
    + struct.pack("!HHIIHHHH", 49152, 443, 1, 0, 0x5002, 1024, 0, 0)
)
buf += struct.pack("<IIII", 1767225600, 0, len(frame), len(frame)) + frame
with open(out, "wb") as f:
    f.write(buf)
print(f"Wrote {len(buf)} bytes to {out}")
