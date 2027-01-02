# blood-pcap

**Analyze `.pcap` and `.pcapng` captures offline — TLS JA4/JA4S fingerprints, DNS tunnel detection, cleartext credential redaction, and attack diffs in one fast pure-Blood binary.**

Zero dependencies, pure Blood `0.0.30` — runs locally on the CLI or in your browser with zero bytes uploaded.

**[Open Browser Studio](https://h4-labs.github.io/blood-pcap/)** · **[Releases](https://github.com/h4-labs/blood-pcap/releases/latest)**

![blood-pcap browser studio analyzing synthetic 4-packet capture offline](docs/studio.png)

## Install in 10 Seconds

```bash
# Linux (x86_64 / arm64, SHA-256 verified)
curl -fsSL https://raw.githubusercontent.com/h4-labs/blood-pcap/main/install.sh | sh

# Homebrew (Linux x86_64 / arm64)
brew install h4-labs/tap/blood-pcap

# Or build from source with Blood 0.0.30
(cd cli && blood build --release -o ../blood-pcap)
```

## Quick Start

```bash
blood-pcap scan capture.pcapng --format text
blood-pcap scan capture.pcap --format sarif --min-severity high
blood-pcap diff before.pcap after.pcap --format svg > delta.svg
blood-pcap mcp                                # 9-tool read-only stdio MCP server
```

## What It Does

- **Parsers & Guards:** PCAP/PCAPNG with NRB name resolution, Ethernet/VLAN/QinQ/SLL/SLL2, IPv4/IPv6 (bounded ext-header chain), TCP/UDP/ICMP/ARP, QUIC v1/v2, and RFC 1035 DNS compression-loop protection.
- **Threat Detectors (`PCAP-SEC-001..036`):** periodic C2 beaconing, SYN scans, ARP spoofing, DNS tunneling/NXDOMAIN bursts/AXFR, SMBv1, SSH-1.x, LLMNR/NBT-NS poisoning, cleartext HTTP/2 (`h2c`), Kerberos RC4 `etype 23`, legacy RDP/SNMP/Telnet/LDAP/POP3/IMAP/MQTT/Modbus, Docker TCP/2375, Memcached, MongoDB, WinRM HTTP, Elasticsearch, unencrypted K8s API, and DoH.
- **TLS & Redaction:** ClientHello/ServerHello **JA4/JA4S** fingerprinting; automatic redaction of HTTP/FTP/SMTP/Redis/LDAP/SNMP/POP3/IMAP/MQTT credentials.
- **Exports & Diff:** Delta SVG, SARIF 2.1.0, JUnit XML, `in-toto` Statement v1, and offline zero-script HTML dossiers.
- **Isolated Core:** `core/` and `wasm/` declare `caps: []` and `deps: []`, enforced by the Blood compiler.

## Limitations

- Focuses on offline packet triage and heuristic protocol checks rather than full Wireshark/Zeek stream reassembly and 1,000+ dissectors.
- Prebuilt release archives target Linux `x86_64` and `arm64` (build from source with Blood `0.0.30` on macOS/Windows, or use the browser studio).
- Blood's `std.crypto` is pre-alpha and unaudited; SHA-256 digests are used for integrity checks only.

## License

Apache-2.0
