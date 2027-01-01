#!/usr/bin/env python3
"""End-to-end stdio MCP protocol test for blood-pcap (8 tools + error codes)."""
import json
import subprocess
import sys

BIN = sys.argv[1]
PCAP = sys.argv[2]

live = subprocess.Popen([BIN, "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
try:
    live.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 99, "method": "initialize", "params": {"protocolVersion": "2026-07-28"}}) + "\n")
    live.stdin.flush()
    first = json.loads(live.stdout.readline())
    assert first["id"] == 99 and first["result"]["serverInfo"]["version"] == "0.12.0", first
    live.stdin.close()
    assert live.wait(timeout=10) == 0
finally:
    if live.poll() is None:
        live.kill()

reqs = [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2026-07-28"}},
    {"jsonrpc": "2.0", "method": "notifications/initialized"},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "pcap_info", "arguments": {"path": PCAP}}},
    {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "pcap_flows", "arguments": {"path": PCAP, "format": "csv"}}},
    {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "pcap_dns", "arguments": {"path": PCAP}}},
    {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "pcap_tls_ja4", "arguments": {"path": PCAP}}},
    {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "pcap_http", "arguments": {"path": PCAP}}},
    {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "pcap_detect", "arguments": {"path": PCAP, "format": "sarif"}}},
    {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "pcap_timeline", "arguments": {"path": PCAP}}},
    {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "pcap_explain_rule", "arguments": {"rule_id": "PCAP-SEC-002"}}},
    {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "pcap_detect", "arguments": {"path": PCAP, "format": "html"}}},
    {"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "pcap_nope", "arguments": {}}},
    {"jsonrpc": "2.0", "id": 13, "method": "nope/method"},
    {"jsonrpc": "2.0", "id": 14},
]

payload = "\n".join(json.dumps(r) for r in reqs) + "\n{bad json\n"
proc = subprocess.run([BIN, "mcp"], input=payload, text=True, capture_output=True, check=True)
msgs = [json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip()]
by_id = {m.get("id"): m for m in msgs}

assert len(msgs) == 15, f"expected 15 responses, got {len(msgs)}"
assert by_id[1]["result"]["serverInfo"]["name"] == "blood-pcap"
assert by_id[1]["result"]["serverInfo"]["version"] == "0.12.0"
assert by_id[1]["result"]["protocolVersion"] == "2026-07-28"
assert len(by_id[2]["result"]["tools"]) == 8
rep = json.loads(by_id[3]["result"]["content"][0]["text"])
assert rep["schema"] == "blood-pcap-report/v1"
assert "proto,src_ip" in by_id[4]["result"]["content"][0]["text"]
assert "dns" in json.loads(by_id[5]["result"]["content"][0]["text"])
assert "tls" in json.loads(by_id[6]["result"]["content"][0]["text"])
assert "http" in json.loads(by_id[7]["result"]["content"][0]["text"])
assert json.loads(by_id[8]["result"]["content"][0]["text"])["version"] == "2.1.0"
assert "Timestamp" in by_id[9]["result"]["content"][0]["text"]
assert "CWE-776" in by_id[10]["result"]["content"][0]["text"]
html_out = by_id[11]["result"]["content"][0]["text"]
assert "default-src 'none'; style-src 'unsafe-inline';" in html_out
assert "<script" not in html_out and "<svg" in html_out and "flow traffic and alert risk" in html_out
assert by_id[12]["error"]["code"] == -32602
assert by_id[13]["error"]["code"] == -32601
assert by_id[14]["error"]["code"] == -32600
assert sum(1 for m in msgs if m.get("id") is None and m.get("error", {}).get("code") == -32700) == 1
print("MCP STDIO SUITE PASSED: 16/16 checks (streaming stdio, 8 tools, html dossier, errors -32600/-32601/-32602/-32700)")
