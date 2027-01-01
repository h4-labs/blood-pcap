# blood-pcap

Zero-authority PCAP / PCAPNG packet parser, flow aggregator, DNS tunneling & compression-loop guard, TLS **JA4 / JA4S** fingerprinter, credential-redacting HTTP inspector, MITRE ATT&CK tag filter, standalone zero-script SVG HTML dossier, and network threat detector written in pure **Blood `0.0.28`** (`4,896` LOC, `deps: []`, `caps: []` core).

## Why this architecture is unique

- **Compiler-proven zero-authority core (`core/`):** declares `deps: []`, `caps: []`, and `test_caps: []`. Untrusted capture bytes literally cannot touch the filesystem, network, process table, environment, clock, random source, or native FFI.
- **Minimal-authority CLI & MCP server (`cli/`):** declares `caps: [.Fs, .Stdio, .Env]` (`.Env` solely for `std.os.args()`), verified by 9 compile-time negative-control packages (`tests/run_leak_controls.sh`).
- **Exhaustive state-machine verification + mutant-kill proofs (`verify-models`):**
  - `pcapng_walker`: `320` `(offset, block_len)` transitions verified strictly monotonic (`mutant_caught=true`).
  - `dns_pointer_cycles`: all `625` directed 4-node DNS compression-pointer graphs (`2,500` start states) verified terminating (`mutant_caught=true`).
  - `ipv6_ext_chain`: `95` extension-header scenarios verified bounded within `MAX_IPV6_EXT_HOPS = 8` (`mutant_caught=true`).
- **Freestanding zero-import WebAssembly workbench (`wasm/`):** compiles bit-for-bit reproducibly to `blood-pcap.wasm` (**0 host imports**, `439,071 B`), powering the 7-tab offline drag-and-drop workbench at [h4-labs.github.io/blood-pcap](https://h4-labs.github.io/blood-pcap/) (`web/index.html`, strict CSP, zero bytes leave the browser, built-in HTML dossier export).
- **Protocol & defensive coverage:**
  - **Containers:** classic PCAP (`us`/`ns`, LE/BE) and PCAPNG (SHB, IDB with `if_tsresol`, EPB, SPB, header/trailer block-length verification).
  - **L2/L3/L4:** Ethernet II, IEEE 802.1Q/QinQ VLAN (`MAX_VLAN_DEPTH = 4`), Linux SLL/SLL2, Raw IP, IPv4, IPv6 (bounded extension-header chain), TCP, UDP, ICMP/ICMPv6, ARP.
  - **DNS:** RFC 1035 dissection (A/AAAA/CNAME/NS/PTR/TXT), pointer-compression cycle guard (`PCAP-SEC-002`), label Shannon entropy & tunneling alert (`PCAP-SEC-001`).
  - **TLS + JA4/JA4S:** ClientHello/ServerHello parsing with GREASE filtering, SNI, ALPN, supported versions, signature algorithms, pure-Blood FIPS 180-4 SHA-256 **JA4** client (`t13d0203h2_<12hex>_<12hex>`) and **JA4S** server (`t130200_1301_234ea6891581`) fingerprints, and deprecated TLS/weak cipher alerts (`PCAP-SEC-006`).
  - **Standalone HTML dossier (`--format html`):** strict CSP (`default-src 'none'; style-src 'unsafe-inline';`), zero scripts, HTML-escaped KPI cards, inline SVG alert-severity bar chart, and bounded (64-row) Alerts, TLS JA4/JA4S, Flows, DNS, and redacted HTTP tables.
  - **HTTP/1.x:** cleartext request/response parsing with strict credential redaction (`Authorization`, `password=`, `token=`, `api_key=`, `secret=` — never emitted; `PCAP-SEC-003`) and suspicious LOLBin/scripting User-Agent to raw IPv4 alerts (`PCAP-SEC-007`).
  - **Protocol & coercion detectors (`PCAP-SEC-011..030`):** SMBv1 downgrade (`PCAP-SEC-011`), cleartext FTP `PASS` (redacted) & SSH-1.x (`PCAP-SEC-012`), LLMNR/NBT-NS poisoning/coercion responses (`PCAP-SEC-013`), cleartext HTTP/2 `h2c` preface (`PCAP-SEC-014`), cleartext Redis/SMTP `AUTH` (redacted; `PCAP-SEC-015`), Kerberos v5 AS-REQ/TGS-REQ RC4-HMAC `etype 23` (`PCAP-SEC-016`), cleartext LDAP Simple Bind (password redacted; `PCAP-SEC-017`), legacy RDP X.224 without TLS/NLA (`PCAP-SEC-018`), SNMPv1/v2c cleartext community strings (redacted; `PCAP-SEC-019`), cleartext POP3/IMAP credentials (redacted; `PCAP-SEC-020`), cleartext Telnet TCP/23 (`PCAP-SEC-021`), unauthenticated Modbus/TCP write commands (`PCAP-SEC-022`), cleartext MQTT CONNECT credentials (redacted; `PCAP-SEC-023`), unencrypted Docker Remote API TCP/2375 (`PCAP-SEC-024`), unauthenticated Memcached commands TCP/11211 (`PCAP-SEC-025`), unencrypted MongoDB wire protocol TCP/27017 (`PCAP-SEC-026`), NTP Mode 6/7 control/monlist queries UDP/123 (`PCAP-SEC-027`), unencrypted WinRM HTTP TCP/5985 (`PCAP-SEC-028`), unauthenticated Elasticsearch HTTP API TCP/9200 (`PCAP-SEC-029`), and cleartext Kubernetes API Server HTTP requests (`PCAP-SEC-030`).
  - **Keyed flow analytics:** `std.SecureMap` (SipHash-1-3) for flow aggregation, periodic beaconing jitter CV (`PCAP-SEC-004`), TCP SYN scan/sweep (`PCAP-SEC-005`), ARP IP-to-MAC spoofing conflicts (`PCAP-SEC-009`), and oversized ICMP payloads (`PCAP-SEC-010`).

> **Note:** Blood `0.0.28` is pre-alpha and `blood-pcap` is pre-1.0 (`v0.x`). Pure-Blood SHA-256 (`core/sha256.blood`) is used solely for non-secret JA4 fingerprinting and deterministic SipHash key seeding — not for secret cryptography.

## Verified metrics (`v0.10.0`)

| Metric | Value |
| --- | --- |
| Rules (`PCAP-SEC-001..030`) | `30` MITRE/CWE-tagged rules |
| WebAssembly (`blood-pcap.wasm`) | `439,071 B` raw, **0 host imports**, reproducible SHA-256 `de3ba4a98e39c7d6fde89aea97865fb69188d853ae1b0ad37fd76d341be7bf3d` |
| Compiler checks (`blood check`, `blood lint`) | `ok: check`, **`0` lint findings** |
| Unit, formal model, and property tests | `18/18` pass (`BLOOD_NO_VERDICT_CACHE=1 blood test`) |
| Compile-time capability leak controls | `9/9` rejected with `service_wiring` |
| MCP stdio test suite | `15/15` checks pass (**8** read-only tools, HTML dossier, JSON-RPC errors `-32600/-32601/-32602/-32700`) |
| Self-audit via `h4-labs/blood-sbom` | `blood_pcap_core`: `none/none`, `blood_pcap_wasm`: `none/none`, `blood_pcap`: `Env,Fs,Stdio` (`0` over-privileged) |

## Quickstart

```bash
# Build native release CLI (Blood 0.0.28)
(cd cli && blood build --release && mv main ../blood-pcap)

# Inspect, detect threats, extract JA4/JA4S / DNS / redacted HTTP, or export SARIF/CSV/timeline/HTML
./blood-pcap info capture.pcapng --format summary
./blood-pcap detect capture.pcap --tag attack.t1071 --min-severity medium --format sarif
./blood-pcap detect capture.pcap --format html > dossier.html
./blood-pcap tags
./blood-pcap tls capture.pcapng
./blood-pcap dns capture.pcap
./blood-pcap http capture.pcap
./blood-pcap flows capture.pcap --format csv   # CWE-1236 formula-safe
./blood-pcap timeline capture.pcap

# Verify formal invariants & mutant-kill proofs
./blood-pcap verify-models

# Read-only stdio MCP server (8 tools) & rule docs
./blood-pcap mcp
./blood-pcap rules
./blood-pcap explain PCAP-SEC-002

# Build freestanding 0-import WebAssembly workbench
(cd wasm && blood build --target wasm32-unknown-unknown --emit cdylib -o ../web/blood-pcap.wasm)
```

## MCP tools (read-only stdio JSON-RPC 2.0)

`pcap_info`, `pcap_flows`, `pcap_dns`, `pcap_tls_ja4`, `pcap_http`, `pcap_detect`, `pcap_timeline`, `pcap_explain_rule`.

## License

Apache-2.0 — see [LICENSE](LICENSE) and [SECURITY.md](SECURITY.md).
