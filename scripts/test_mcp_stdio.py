#!/usr/bin/env python3
"""End-to-end stdio MCP protocol test for blood-pcap (9 tools + error codes)."""
import json
import subprocess
import sys
import tempfile

BIN = sys.argv[1]
PCAP = sys.argv[2]

b_tmp = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
b_tmp.write(json.dumps({"schema": "blood-pcap-report/v1", "source": "a.pcap", "alerts": [], "tls": [], "dns": [], "http": []}))
b_tmp.close()
h_tmp = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
h_tmp.write(json.dumps({"schema": "blood-pcap-report/v1", "source": "b.pcap", "alerts": [], "tls": [{"is_server": True, "ja4s": "t120200_bad", "sni": "<script>x</script>", "weak": True, "weak_reason": "RC4"}], "dns": [], "http": []}))
h_tmp.close()
BASE_JSON, HEAD_JSON = b_tmp.name, h_tmp.name

live = subprocess.Popen([BIN, "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
try:
    live.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 99, "method": "initialize", "params": {"protocolVersion": "2026-07-28"}}) + "\n")
    live.stdin.flush()
    first = json.loads(live.stdout.readline())
    assert first["id"] == 99 and first["result"]["serverInfo"]["version"] == "0.15.0", first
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
    {"jsonrpc": "2.0", "id": 16, "method": "tools/call", "params": {"name": "pcap_detect", "arguments": {"path": PCAP, "format": "intoto"}}},
    {"jsonrpc": "2.0", "id": 15, "method": "tools/call", "params": {"name": "pcap_diff", "arguments": {"base_path": BASE_JSON, "head_path": HEAD_JSON, "format": "svg"}}},
    {"jsonrpc": "2.0", "id": 17, "method": "tools/call", "params": {"name": "pcap_diff", "arguments": {"base_path": BASE_JSON, "head_path": HEAD_JSON, "format": "intoto"}}},
    {"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "pcap_nope", "arguments": {}}},
    {"jsonrpc": "2.0", "id": 13, "method": "nope/method"},
    {"jsonrpc": "2.0", "id": 14},
]

payload = "\n".join(json.dumps(r) for r in reqs) + "\n{bad json\n"
proc = subprocess.run([BIN, "mcp"], input=payload, text=True, capture_output=True, check=True)
msgs = [json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip()]
by_id = {m.get("id"): m for m in msgs}

assert len(msgs) == 18, f"expected 18 responses, got {len(msgs)}"
assert by_id[1]["result"]["serverInfo"]["name"] == "blood-pcap"
assert by_id[1]["result"]["serverInfo"]["version"] == "0.15.0"
assert by_id[1]["result"]["protocolVersion"] == "2026-07-28"
assert len(by_id[2]["result"]["tools"]) == 9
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
diff_svg = by_id[15]["result"]["content"][0]["text"]
assert "<svg" in diff_svg and 'data-verdict="regressed"' in diff_svg and "<script" not in diff_svg and "&lt;script&gt;" in diff_svg
it_rep = json.loads(by_id[16]["result"]["content"][0]["text"])
assert it_rep["_type"] == "https://in-toto.io/Statement/v1" and it_rep["predicateType"].endswith("/pcap-report/v1")
assert len(it_rep["subject"][0]["digest"]["sha256"]) == 64
it_diff = json.loads(by_id[17]["result"]["content"][0]["text"])
assert it_diff["_type"] == "https://in-toto.io/Statement/v1" and it_diff["predicateType"].endswith("/pcap-diff/v1")
assert len(it_diff["subject"][0]["digest"]["sha256"]) == 64 and it_diff["predicate"]["newJa4Count"] == 1
assert by_id[12]["error"]["code"] == -32602
assert by_id[13]["error"]["code"] == -32601
assert by_id[14]["error"]["code"] == -32600
assert sum(1 for m in msgs if m.get("id") is None and m.get("error", {}).get("code") == -32700) == 1
print("MCP STDIO SUITE PASSED: 20/20 checks (streaming stdio, 9 tools, pcap_diff svg+intoto, report intoto, html dossier, errors -32600/-32601/-32602/-32700)")
