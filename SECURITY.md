# Security Policy

## Architecture & Isolation Guarantees

`blood-pcap` parses untrusted PCAP/PCAPNG captures, Ethernet/VLAN/IPv4/IPv6/TCP/UDP/ICMP/ARP headers, DNS messages, TLS handshakes, and cleartext HTTP payloads in pure Blood (`0.0.27`):

- **`core/` and `wasm/` declare `deps: []`, `caps: []`:** no filesystem, network, process, environment, clock, random source, or native FFI calls.
- **`cli/` declares `caps: [.Fs, .Stdio, .Env]`** (`.Env` solely for `std.os.args()`), verified by 9 compile-time negative-control packages (`tests/run_leak_controls.sh`).
- **Zero-import WebAssembly:** `blood-pcap.wasm` exposes `bpcap_analyze` with `0` host imports.
- **Parser DoS defenses:** bounded VLAN QinQ depth (`4`), bounded IPv6 extension-header chain (`8`), RFC 1035 DNS compression-pointer cycle detection + depth (`16`) + label (`128`) + output byte (`512`) limits, keyed `std.SecureMap` (SipHash-1-3) for flow/ARP/SYN tables, and strictly monotonic PCAPNG block length/trailer validation.
- **Credential redaction:** cleartext HTTP `Authorization` headers and sensitive query values (`password=`, `token=`, `api_key=`, `secret=`) are flagged (`PCAP-SEC-003`) and never emitted.

> **Note:** Blood `0.0.27` is pre-alpha. The pure-Blood SHA-256 implementation (`core/sha256.blood`) is used solely for non-secret JA4 TLS fingerprinting and deterministic SipHash key seeding — not for secret cryptography.

## Reporting Vulnerabilities

Report security issues privately via GitHub Private Vulnerability Reporting on `h4-labs/blood-pcap`.
