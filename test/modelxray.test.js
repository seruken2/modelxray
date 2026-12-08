import test from "node:test";
import assert from "node:assert/strict";
import {
  analyzeBuffer,
  analyzeModelText,
  PRESETS,
  toSarif,
} from "../src/index.js";

test("disassembles PyTorch ZIP+Pickle STACK_GLOBAL posix.system RCE statically", async () => {
  const preset = PRESETS.find((p) => p.id === "pytorch-pickle-rce");
  const bytes = preset.buildBytes();
  const res = await analyzeBuffer(bytes, preset.filename);
  assert.equal(res.valid, true);
  assert.ok(res.findings.some((f) => f.id === "MX-001"));
  assert.ok(res.extras.opcodeTrace.some((op) => op.op === "STACK_GLOBAL" && op.dangerous));
  assert.equal(res.extras.mlbom.specVersion, "1.6");
  assert.equal(res.extras.mlbom.bomFormat, "CycloneDX");
});

test("parses GGUF v3 header without scanning tensor weights and detects Jinja2 SSTI", async () => {
  const preset = PRESETS.find((p) => p.id === "gguf-jinja-ssti");
  const bytes = preset.buildBytes();
  const res = await analyzeBuffer(bytes, preset.filename);
  assert.equal(res.valid, true);
  assert.equal(res.detectedFormat, "GGUF v3 Binary");
  assert.ok(res.findings.some((f) => f.id === "MX-003"));
  assert.equal(res.extras.metadata.architecture, "qwen2");
});

test("detects Safetensors polyglot unreferenced trailing bytes and verifies clean binary", async () => {
  const poly = PRESETS.find((p) => p.id === "safetensors-polyglot");
  const polyRes = await analyzeBuffer(poly.buildBytes(), poly.filename);
  assert.ok(polyRes.findings.some((f) => f.id === "MX-007"));

  const clean = PRESETS.find((p) => p.id === "clean-safetensors");
  const cleanRes = await analyzeBuffer(clean.buildBytes(), clean.filename);
  assert.equal(cleanRes.findings.length, 0);
  assert.equal(cleanRes.score, 100);
});

test("detects HuggingFace auto_map trust_remote_code and modeling_*.py RCE + valid SARIF", () => {
  const hf = PRESETS.find((p) => p.id === "hf-trust-remote-code");
  const res = analyzeModelText(hf.content, hf.filename);
  assert.ok(res.findings.some((f) => f.id === "MX-005"));
  assert.ok(res.findings.some((f) => f.id === "MX-006"));
  assert.ok(res.findings.some((f) => f.id === "MX-003"));

  const sarif = toSarif(res, hf.filename);
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].tool.driver.name, "modelxray");
});
