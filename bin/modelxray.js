#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import { analyzeFileSlice, analyzeModelText, toMarkdown, toSarif } from "../src/index.js";

function printHelp() {
  console.log(`modelxray v0.1.0 — Zero-Download Model Artifact Dissector & ML-BOM Generator

Usage:
  modelxray <file> [options]

Options:
  --format <text|json|sarif|mlbom|markdown>  Output format (default: text)
  --fail-on <critical|high|medium|low>       Exit non-zero threshold (default: high)
  --help                                     Show help
`);
}

const args = process.argv.slice(2);
if (args.length === 0 || args.includes("--help") || args.includes("-h")) {
  printHelp();
  process.exit(0);
}

let target = null;
let format = "text";
let failOn = "high";

for (let i = 0; i < args.length; i++) {
  const arg = args[i];
  if (arg === "--format" && args[i + 1]) format = args[++i];
  else if (arg === "--fail-on" && args[i + 1]) failOn = args[++i];
  else if (!arg.startsWith("-")) target = arg;
}

if (!target) {
  printHelp();
  process.exit(2);
}

const stat = fs.statSync(target);
const fd = fs.openSync(target, "r");
let result;
try {
  const filename = path.basename(target);
  if (filename.endsWith(".json") || filename.endsWith(".py") || filename.endsWith(".jinja")) {
    result = analyzeModelText(fs.readFileSync(target, "utf8"), filename);
  } else {
    result = await analyzeFileSlice(
      async (start, end) => {
        const safeStart = Math.max(0, start);
        const safeEnd = Math.min(stat.size, end);
        const len = Math.max(0, safeEnd - safeStart);
        const buf = Buffer.alloc(len);
        if (len > 0) fs.readSync(fd, buf, 0, len, safeStart);
        return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
      },
      stat.size,
      filename
    );
  }
} finally {
  fs.closeSync(fd);
}

if (!result.valid) {
  console.error(`Error: ${result.parseError}`);
  process.exit(2);
}

if (format === "json") {
  console.log(JSON.stringify(result, null, 2));
} else if (format === "sarif") {
  console.log(JSON.stringify(toSarif(result, target), null, 2));
} else if (format === "mlbom") {
  console.log(JSON.stringify(result.extras.mlbom, null, 2));
} else if (format === "markdown") {
  console.log(toMarkdown(result));
} else {
  const s = result.summary;
  console.log(`modelxray · ${result.detectedFormat} · Score ${result.score}/100`);
  if (result.extras?.telemetryBytes) {
    console.log(`Bytes Read: ${result.extras.telemetryBytes.ratioLabel}`);
  }
  console.log(
    `Critical: ${s.critical} | High: ${s.high} | Medium: ${s.medium} | Low: ${s.low} | Passed: ${s.passed}\n`
  );
  for (const f of result.findings) {
    console.log(`[${f.severity.toUpperCase()}] ${f.id} (${f.resource}): ${f.title}`);
    console.log(`  Impact: ${f.exploit}`);
    console.log(`  Fix:    ${f.remediation}\n`);
  }
}

const ranks = { critical: 4, high: 3, medium: 2, low: 1, none: 99 };
const threshold = ranks[failOn] || 3;
const triggered = result.findings.some((f) => (ranks[f.severity] || 0) >= threshold);
process.exit(triggered ? 1 : 0);
