import assert from "node:assert/strict";
import fs from "node:fs";

const wasmPath = process.argv[2] || "web/blood-pcap.wasm";
const pcapPath = process.argv[3] || "";
const bytes = fs.readFileSync(wasmPath);

const mod = await WebAssembly.compile(bytes);
const imports = WebAssembly.Module.imports(mod);
assert.equal(imports.length, 0, `expected 0 imports, got ${JSON.stringify(imports)}`);
console.log(`PASS [1/4]: 0 host imports (${bytes.length} bytes)`);

async function runCall(inputBytes, filename, fmt) {
  const inst = await WebAssembly.instantiate(mod, {});
  const w = inst.exports;
  if (typeof w.__wasm_call_ctors === "function") w.__wasm_call_ctors();
  const enc = new TextEncoder(), dec = new TextDecoder();
  const fn = enc.encode(filename), fm = enc.encode(fmt);
  const inLen = Math.max(1, inputBytes.length), fnLen = Math.max(1, fn.length), fmLen = Math.max(1, fm.length);
  const inP = w.blood_alloc(inLen, 16) >>> 0, fnP = w.blood_alloc(fnLen, 16) >>> 0, fmP = w.blood_alloc(fmLen, 16) >>> 0;
  let outCap = Math.max(131072, inputBytes.length * 4), outP = w.blood_alloc(outCap, 16) >>> 0, trapped = false;
  try {
    new Uint8Array(w.memory.buffer, inP, inputBytes.length).set(inputBytes);
    new Uint8Array(w.memory.buffer, fnP, fn.length).set(fn);
    new Uint8Array(w.memory.buffer, fmP, fm.length).set(fm);
    let n = w.bpcap_analyze(inP, inputBytes.length, fnP, fn.length, fmP, fm.length, outP, outCap);
    if (n < 0) {
      w.blood_free(outP, outCap);
      outCap = (-n) + 64;
      outP = w.blood_alloc(outCap, 16) >>> 0;
      n = w.bpcap_analyze(inP, inputBytes.length, fnP, fn.length, fmP, fm.length, outP, outCap);
    }
    assert.ok(n >= 0, `bpcap_analyze returned ${n}`);
    return dec.decode(new Uint8Array(w.memory.buffer, outP, n));
  } catch (e) { trapped = true; throw e; }
  finally {
    if (!trapped) { w.blood_free(inP, inLen); w.blood_free(fnP, fnLen); w.blood_free(fmP, fmLen); w.blood_free(outP, outCap); }
  }
}

async function runDiffCall(baseStr, headStr, fmt) {
  const inst = await WebAssembly.instantiate(mod, {});
  const w = inst.exports;
  if (typeof w.__wasm_call_ctors === "function") w.__wasm_call_ctors();
  const enc = new TextEncoder(), dec = new TextDecoder();
  const bb = enc.encode(baseStr), hb = enc.encode(headStr), fm = enc.encode(fmt);
  const bl = Math.max(1, bb.length), hl = Math.max(1, hb.length), fl = Math.max(1, fm.length);
  const bP = w.blood_alloc(bl, 16) >>> 0, hP = w.blood_alloc(hl, 16) >>> 0, fP = w.blood_alloc(fl, 16) >>> 0;
  let outCap = Math.max(131072, (bb.length + hb.length) * 4), outP = w.blood_alloc(outCap, 16) >>> 0, trapped = false;
  try {
    new Uint8Array(w.memory.buffer, bP, bb.length).set(bb);
    new Uint8Array(w.memory.buffer, hP, hb.length).set(hb);
    new Uint8Array(w.memory.buffer, fP, fm.length).set(fm);
    let n = w.bpcap_diff(bP, bb.length, hP, hb.length, fP, fm.length, outP, outCap);
    if (n < 0) {
      w.blood_free(outP, outCap);
      outCap = (-n) + 64;
      outP = w.blood_alloc(outCap, 16) >>> 0;
      n = w.bpcap_diff(bP, bb.length, hP, hb.length, fP, fm.length, outP, outCap);
    }
    assert.ok(n >= 0, `bpcap_diff returned ${n}`);
    return dec.decode(new Uint8Array(w.memory.buffer, outP, n));
  } catch (e) { trapped = true; throw e; }
  finally {
    if (!trapped) { w.blood_free(bP, bl); w.blood_free(hP, hl); w.blood_free(fP, fl); w.blood_free(outP, outCap); }
  }
}

const rulesOut = JSON.parse(await runCall(new Uint8Array(0), "rules", "rules"));
assert.equal(rulesOut.rules.length, 36);
console.log("PASS [2/6]: rules JSON (36 PCAP-SEC rules)");

const badOut = JSON.parse(await runCall(new Uint8Array([1, 2, 3, 4]), "bad.pcap", "json"));
assert.equal(badOut.format, "unknown");
console.log("PASS [3/6]: malformed input rejected safely");

if (pcapPath && fs.existsSync(pcapPath)) {
  const pcap = new Uint8Array(fs.readFileSync(pcapPath));
  const rep = JSON.parse(await runCall(pcap, pcapPath, "json"));
  assert.ok(rep.stats.total_packets > 0);
  const tlsOut = JSON.parse(await runCall(pcap, pcapPath, "tls"));
  assert.ok(Array.isArray(tlsOut.tls));
  for (const t of tlsOut.tls) assert.ok(typeof t.ja4s === "string");
  const junitOut = await runCall(pcap, pcapPath, "junit");
  assert.ok(junitOut.includes("<testsuites name=\"blood-pcap\">") && junitOut.includes("</testsuites>"));
  const htmlOut = await runCall(pcap, pcapPath, "html");
  assert.ok(htmlOut.includes("default-src 'none'; style-src 'unsafe-inline';"));
  assert.ok(htmlOut.includes("<svg"));
  assert.ok(!htmlOut.includes("<script"));
  console.log(`PASS [4/6]: real capture parsed in 0-import wasm32 (pkts=${rep.stats.total_packets}, flows=${rep.stats.flows}, dns=${rep.stats.dns}, tls=${rep.stats.tls}, http=${rep.stats.http}, alerts=${rep.alerts.length}, html=${htmlOut.length}B)`);
} else {
  const junitOut = await runCall(new Uint8Array([1, 2, 3, 4]), "bad.pcap", "junit");
  assert.ok(junitOut.includes("<testsuites name=\"blood-pcap\">"));
  const htmlOut = await runCall(new Uint8Array([1, 2, 3, 4]), "bad.pcap", "html");
  assert.ok(htmlOut.includes("default-src 'none'; style-src 'unsafe-inline';") && !htmlOut.includes("<script"));
  console.log("PASS [4/6]: html dossier verified on fallback input (no file arg)");
}

const bDiff = JSON.stringify({ schema: "blood-pcap-report/v1", source: "a<1>.pcap", alerts: [{ rule_id: "PCAP-SEC-004", severity: "high", src_ip: "10.0.0.1", dst_ip: "198.51.100.7", message: "old" }], tls: [], dns: [], http: [] });
const hDiff = JSON.stringify({ schema: "blood-pcap-report/v1", source: "b<2>.pcap", alerts: [], tls: [{ is_server: true, ja4s: "t120200_bad", sni: "<script>x</script>", weak: true, weak_reason: "RC4" }], dns: [{ qname: "loop.test", loop_blocked: true, max_label_len: 9 }], http: [{ credential_hint: true, host: "h.local", method_or_status: "POST", credential_kind: "basic" }] });
const dJson = JSON.parse(await runDiffCall(bDiff, hDiff, "json"));
assert.equal(dJson.schema, "blood-pcap-diff/v1");
assert.equal(dJson.verdict, "mixed");
assert.equal(dJson.introduced_count, 3);
assert.equal(dJson.fixed_count, 1);
assert.equal(dJson.new_ja4_count, 1);
const dSvg = await runDiffCall(bDiff, hDiff, "svg");
assert.ok(dSvg.includes("<svg") && dSvg.includes('data-verdict="mixed"') && !dSvg.includes("<script") && dSvg.includes("&lt;script&gt;"));
const dSarif = JSON.parse(await runDiffCall(bDiff, hDiff, "sarif"));
assert.equal(dSarif.version, "2.1.0");
assert.equal(dSarif.runs[0].results.length, 3);
assert.match(dSarif.runs[0].results[0].partialFingerprints.primaryLocationLineHash, /^[0-9a-f]{64}$/);
const dJunit = await runDiffCall(bDiff, hDiff, "junit");
assert.ok(dJunit.includes('<testsuites name="blood-pcap-diff" tests="4" failures="3"') && !dJunit.includes("<script>"));
const dIntoto = JSON.parse(await runDiffCall(bDiff, hDiff, "intoto"));
assert.equal(dIntoto._type, "https://in-toto.io/Statement/v1");
assert.equal(dIntoto.predicateType, "https://h4-labs.github.io/blood-pcap/predicates/pcap-diff/v1");
assert.match(dIntoto.subject[0].digest.sha256, /^[0-9a-f]{64}$/);
const rIntoto = JSON.parse(await runCall(new Uint8Array([1, 2, 3, 4]), "bad.pcap", "intoto"));
assert.equal(rIntoto._type, "https://in-toto.io/Statement/v1");
assert.equal(rIntoto.predicateType, "https://h4-labs.github.io/blood-pcap/predicates/pcap-report/v1");
assert.match(rIntoto.subject[0].digest.sha256, /^[0-9a-f]{64}$/);
console.log(`PASS [5/6]: bpcap_diff JSON + SVG + SARIF 2.1.0 + JUnit XML + in-toto v1 (verdict=${dJson.verdict}, new_ja4=${dJson.new_ja4_count}, svg=${dSvg.length}B)`);
const dErr = JSON.parse(await runDiffCall("{bad", hDiff, "json"));
assert.ok(typeof dErr.error === "string" && dErr.error.length > 0);
console.log(`PASS [6/6]: bpcap_diff rejects malformed JSON safely (${dErr.error})`);
console.log("ALL WASM32 NODE RUNTIME TESTS PASSED");
