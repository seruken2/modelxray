import { analyzeJinjaTemplate } from "./jinja.js";
import { disassemblePickle } from "./pickle.js";
import { sha256Hex } from "./sha256.js";
import { generateMlBom } from "./mlbom.js";

const WEIGHTS = { critical: 25, high: 15, medium: 7, low: 3 };

const DTYPE_BYTES = {
  BOOL: 1,
  U8: 1,
  I8: 1,
  F8_E5M2: 1,
  F8_E4M3: 1,
  I16: 2,
  U16: 2,
  F16: 2,
  BF16: 2,
  I32: 4,
  U32: 4,
  F32: 4,
  I64: 8,
  U64: 8,
  F64: 8,
};

function formatByteLabel(bytes) {
  if (bytes >= 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${bytes} B`;
}

function buildTelemetry(bytesRead, totalBytes) {
  const pct = totalBytes > 0 ? Math.min(100, (bytesRead / totalBytes) * 100) : 100;
  return {
    bytesRead,
    totalBytes,
    bytesReadLabel: formatByteLabel(bytesRead),
    totalBytesLabel: formatByteLabel(totalBytes),
    ratioLabel: `${formatByteLabel(bytesRead)} of ${formatByteLabel(totalBytes)} (${pct < 0.1 && totalBytes > 0 ? "<0.1" : pct.toFixed(1)}%) — 0 bytes uploaded`,
  };
}

async function inflateRawBytes(compressed) {
  if (typeof DecompressionStream !== "undefined") {
    const ds = new DecompressionStream("deflate-raw");
    const writer = ds.writable.getWriter();
    writer.write(compressed);
    writer.close();
    const out = await new Response(ds.readable).arrayBuffer();
    return new Uint8Array(out);
  }
  throw new Error("Deflate DecompressionStream unavailable in this runtime");
}

function finalizeResult({
  detectedFormat,
  findings,
  passedChecks,
  segments,
  headerSha256,
  metadata = {},
  opcodeTrace = [],
  chatTemplate = null,
  bytesRead,
  totalBytes,
  modelName,
  inspectedTextSummary = "",
}) {
  const summary = {
    critical: findings.filter((f) => f.severity === "critical").length,
    high: findings.filter((f) => f.severity === "high").length,
    medium: findings.filter((f) => f.severity === "medium").length,
    low: findings.filter((f) => f.severity === "low").length,
    passed: passedChecks.length,
  };
  const penalty = findings.reduce((acc, f) => acc + (WEIGHTS[f.severity] || 5), 0);
  const score = Math.max(0, Math.min(100, 100 - penalty));

  const nodes = segments.map((s, idx) => ({
    id: `seg_${idx}`,
    label: s.label,
    sublabel: `${formatByteLabel(s.size)} @ 0x${s.offset.toString(16)}`,
    zone: "anatomy",
    status: s.status,
  }));
  const edges = [];
  for (let i = 0; i < nodes.length - 1; i++) {
    edges.push({
      from: nodes[i].id,
      to: nodes[i + 1].id,
      label: "next region",
      status: nodes[i + 1].status === "danger" ? "danger" : "safe",
    });
  }

  const base = {
    tool: "modelxray",
    version: "0.1.0",
    valid: true,
    score,
    summary,
    detectedFormat,
    findings,
    passedChecks,
    graph: {
      kind: "anatomy",
      nodes,
      edges,
      segments,
    },
    extras: {
      headerSha256,
      metadata,
      opcodeTrace,
      chatTemplate,
      telemetryBytes: buildTelemetry(bytesRead, totalBytes),
      inspectedTextSummary,
    },
  };
  base.extras.mlbom = generateMlBom(base, modelName);
  return base;
}

async function analyzeSafetensors(readSlice, totalBytes, filename) {
  let bytesRead = 0;
  const lenBuf = await readSlice(0, Math.min(8, totalBytes));
  bytesRead += lenBuf.length;
  const dv = new DataView(lenBuf.buffer, lenBuf.byteOffset, lenBuf.byteLength);
  const headerLenBig = dv.getBigUint64(0, true);
  const findings = [];
  const passedChecks = [];

  if (headerLenBig > 100n * 1024n * 1024n || 8n + headerLenBig > BigInt(totalBytes)) {
    findings.push({
      id: "MX-007",
      severity: "critical",
      title: "Malformed Safetensors header length exceeds file bounds or 100MB limit",
      description: `Declared header length (${headerLenBig.toString()} bytes) is invalid for file size ${totalBytes}.`,
      exploit: "Header length integer overflow / DoS or crafted polyglot framing in tensor loader.",
      remediation: "Re-export tensor checkpoint using canonical safetensors library.",
      controls: ["CWE-190", "Safetensors Spec"],
      lineStart: 1,
      lineEnd: 1,
      resource: filename,
    });
    return finalizeResult({
      detectedFormat: "Safetensors (Malformed)",
      findings,
      passedChecks,
      segments: [{ label: "Corrupted Header", offset: 0, size: bytesRead, status: "danger", detail: "Invalid u64 length" }],
      headerSha256: sha256Hex(lenBuf),
      bytesRead,
      totalBytes,
      modelName: filename,
    });
  }

  const headerLen = Number(headerLenBig);
  const headerBytes = await readSlice(8, 8 + headerLen);
  bytesRead += headerBytes.length;
  const headerHash = sha256Hex(headerBytes);
  const headerStr = new TextDecoder().decode(headerBytes);
  let headerObj;
  try {
    headerObj = JSON.parse(headerStr);
  } catch (err) {
    findings.push({
      id: "MX-007",
      severity: "critical",
      title: "Invalid JSON inside Safetensors header",
      description: err.message,
      exploit: "Corrupted or polyglot header cannot be verified.",
      remediation: "Re-serialize weights cleanly via safetensors.torch.save_file.",
      controls: ["CWE-20"],
      lineStart: 1,
      lineEnd: 1,
      resource: filename,
    });
    return finalizeResult({
      detectedFormat: "Safetensors (Invalid JSON)",
      findings,
      passedChecks,
      segments: [{ label: "JSON Header", offset: 8, size: headerLen, status: "danger", detail: "Parse failure" }],
      headerSha256: headerHash,
      bytesRead,
      totalBytes,
      modelName: filename,
    });
  }

  const dataBase = 8 + headerLen;
  const tensors = [];
  let maxEnd = 0;
  let overlapFound = false;

  for (const [key, val] of Object.entries(headerObj)) {
    if (key === "__metadata__") continue;
    const [start, end] = val.data_offsets || [0, 0];
    const elemBytes = DTYPE_BYTES[val.dtype] || 1;
    const expectedElems = (val.shape || []).reduce((a, b) => a * b, 1);
    if (end < start || dataBase + end > totalBytes || (expectedElems * elemBytes !== end - start && val.shape?.length)) {
      overlapFound = true;
    }
    tensors.push({ name: key, start, end, dtype: val.dtype, shape: val.shape });
    if (end > maxEnd) maxEnd = end;
  }

  tensors.sort((a, b) => a.start - b.start);
  let expectedCursor = 0;
  let gapBytes = 0;
  for (const t of tensors) {
    if (t.start < expectedCursor) overlapFound = true;
    if (t.start > expectedCursor) gapBytes += t.start - expectedCursor;
    expectedCursor = Math.max(expectedCursor, t.end);
  }
  const trailingBytes = Math.max(0, totalBytes - (dataBase + maxEnd));

  if (overlapFound) {
    findings.push({
      id: "MX-007",
      severity: "high",
      title: "Safetensors non-monotonic or out-of-bounds tensor data_offsets",
      description: "Tensor offsets overlap, mismatch declared shape*dtype, or extend past EOF.",
      exploit: "Malformed offsets can trigger memory corruption or undefined tensor aliasing during mmap.",
      remediation: "Re-export Safetensors with verified monotonic contiguous tensor ranges.",
      controls: ["CWE-119", "Safetensors Validation"],
      lineStart: 1,
      lineEnd: 1,
      resource: filename,
    });
  }

  if (trailingBytes > 0 || gapBytes > 0) {
    findings.push({
      id: "MX-007",
      severity: "high",
      title: `Safetensors unreferenced payload bytes detected (${trailingBytes}B trailing, ${gapBytes}B gaps)`,
      description: `File contains ${trailingBytes + gapBytes} bytes outside all declared tensor data_offsets.`,
      exploit: "Polyglot attack technique: attackers append ZIP/Pickle or executable payloads after tensor weights to disguise malware inside a .safetensors extension.",
      remediation: "Inspect or strip trailing unreferenced bytes before distributing or loading into trusted pipelines.",
      controls: ["MITRE ATLAS AML.T0010", "CWE-434"],
      lineStart: 1,
      lineEnd: 1,
      resource: filename,
    });
  } else if (!overlapFound) {
    passedChecks.push({
      id: "MX-PASS-SAFE",
      title: "Pure Safetensors layout verified (zero code execution & zero polyglot gaps)",
      detail: `${tensors.length} tensors occupy exact contiguous range with 0 unreferenced trailing bytes.`,
    });
  }

  const meta = headerObj.__metadata__ || {};
  if (meta.chat_template) {
    findings.push(...analyzeJinjaTemplate(meta.chat_template, "safetensors.__metadata__.chat_template"));
  }

  const segments = [
    { label: "u64 Header Len", offset: 0, size: 8, status: "safe", detail: `${headerLen} B` },
    { label: "JSON Tensor Table", offset: 8, size: headerLen, status: overlapFound ? "danger" : "safe", detail: `${tensors.length} tensors` },
    { label: "Tensor Weight Region", offset: dataBase, size: maxEnd, status: "neutral", detail: "Skipped zero-download" },
  ];
  if (trailingBytes > 0) {
    segments.push({
      label: "Unreferenced Trailing Bytes",
      offset: dataBase + maxEnd,
      size: trailingBytes,
      status: "danger",
      detail: "Potential polyglot payload!",
    });
  }

  return finalizeResult({
    detectedFormat: "Safetensors Binary Header",
    findings,
    passedChecks,
    segments,
    headerSha256: headerHash,
    metadata: { ...meta, tensorCount: tensors.length },
    chatTemplate: meta.chat_template || null,
    bytesRead,
    totalBytes,
    modelName: filename,
    inspectedTextSummary: JSON.stringify(headerObj, null, 2).slice(0, 6000),
  });
}

async function analyzeGguf(readSlice, totalBytes, filename) {
  const headSize = Math.min(totalBytes, 512 * 1024);
  const buf = await readSlice(0, headSize);
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const dec = new TextDecoder("utf-8", { fatal: false });
  const findings = [];
  const passedChecks = [];

  const version = dv.getUint32(4, true);
  const tensorCount = Number(dv.getBigUint64(8, true));
  const kvCount = Number(dv.getBigUint64(16, true));
  let pos = 24;

  const readStr = () => {
    if (pos + 8 > buf.length) return "";
    const n = Number(dv.getBigUint64(pos, true));
    pos += 8;
    const safeN = Math.min(n, buf.length - pos);
    const s = dec.decode(buf.subarray(pos, pos + safeN));
    pos += safeN;
    return s;
  };

  const skipOrReadValue = (vtype) => {
    switch (vtype) {
      case 0: case 1: case 7: {
        const val = vtype === 7 ? Boolean(buf[pos]) : buf[pos];
        pos += 1;
        return val;
      }
      case 2: case 3: {
        const val = vtype === 2 ? dv.getUint16(pos, true) : dv.getInt16(pos, true);
        pos += 2;
        return val;
      }
      case 4: case 5: case 6: {
        const val = vtype === 6 ? dv.getFloat32(pos, true) : vtype === 4 ? dv.getUint32(pos, true) : dv.getInt32(pos, true);
        pos += 4;
        return val;
      }
      case 8:
        return readStr();
      case 9: {
        const elemType = dv.getUint32(pos, true);
        const arrLen = Number(dv.getBigUint64(pos + 4, true));
        pos += 12;
        const cap = Math.min(arrLen, 32);
        const items = [];
        for (let i = 0; i < arrLen && pos < buf.length; i++) {
          const v = skipOrReadValue(elemType);
          if (i < cap) items.push(v);
        }
        return items;
      }
      case 10: case 11: case 12: {
        const val = Number(dv.getBigUint64(pos, true));
        pos += 8;
        return val;
      }
      default:
        pos = buf.length;
        return null;
    }
  };

  const kv = {};
  for (let i = 0; i < kvCount && pos + 12 < buf.length; i++) {
    const key = readStr();
    const vtype = dv.getUint32(pos, true);
    pos += 4;
    kv[key] = skipOrReadValue(vtype);
  }

  const chatTemplate = kv["tokenizer.chat_template"] || null;
  if (chatTemplate) {
    const jFindings = analyzeJinjaTemplate(chatTemplate, "gguf:tokenizer.chat_template");
    findings.push(...jFindings);
    if (jFindings.length === 0) {
      passedChecks.push({
        id: "MX-PASS-JINJA",
        title: "Embedded GGUF chat_template passed SSTI checks",
        detail: "No Jinja2 sandbox escape dunders or |attr chains detected.",
      });
    }
  }

  const meta = {
    version: `GGUF v${version}`,
    architecture: kv["general.architecture"] || "unknown",
    name: kv["general.name"] || filename,
    license: kv["general.license"] || "unspecified",
    sourceUrl: kv["general.source.url"] || undefined,
    tensorCount,
  };

  if (!kv["general.license"] && !kv["general.source.url"]) {
    findings.push({
      id: "MX-009",
      severity: "low",
      title: "Missing GGUF provenance metadata (general.license / general.source.url)",
      description: "Quantized GGUF header omits upstream origin and license fields.",
      exploit: "Reduces auditability in CycloneDX ML-BOM compliance pipelines.",
      remediation: "Include general.license and general.source.url during llama.cpp conversion.",
      controls: ["CycloneDX 1.6 ML-BOM"],
      lineStart: 1,
      lineEnd: 1,
      resource: filename,
    });
  } else {
    passedChecks.push({
      id: "MX-PASS-PROV",
      title: "GGUF provenance metadata present",
      detail: `License: ${meta.license}, Architecture: ${meta.architecture}.`,
    });
  }

  const headerSlice = buf.subarray(0, pos);
  const headerHash = sha256Hex(headerSlice);
  const segments = [
    { label: `GGUF v${version} Header`, offset: 0, size: 24, status: "safe", detail: `${kvCount} KV entries` },
    {
      label: "KV Metadata & chat_template",
      offset: 24,
      size: Math.max(0, pos - 24),
      status: findings.some((f) => f.severity === "critical") ? "danger" : "safe",
      detail: chatTemplate ? "Contains tokenizer.chat_template" : "Metadata only",
    },
    {
      label: "Quantized Tensor Weights",
      offset: pos,
      size: Math.max(0, totalBytes - pos),
      status: "neutral",
      detail: `${tensorCount} tensors skipped`,
    },
  ];

  return finalizeResult({
    detectedFormat: `GGUF v${version} Binary`,
    findings,
    passedChecks,
    segments,
    headerSha256: headerHash,
    metadata: meta,
    chatTemplate,
    bytesRead: buf.length,
    totalBytes,
    modelName: filename,
    inspectedTextSummary: JSON.stringify({ ...meta, "tokenizer.chat_template": chatTemplate }, null, 2),
  });
}

async function analyzePyTorchZip(readSlice, totalBytes, filename) {
  let bytesRead = 0;
  const tailStart = Math.max(0, totalBytes - 65557);
  const tail = await readSlice(tailStart, totalBytes);
  bytesRead += tail.length;
  const dvTail = new DataView(tail.buffer, tail.byteOffset, tail.byteLength);

  // Locate EOCD signature 0x06054b50 from tail backwards
  let eocdOffset = -1;
  for (let i = tail.length - 22; i >= 0; i--) {
    if (dvTail.getUint32(i, true) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }

  const findings = [];
  const passedChecks = [];
  const opcodeTrace = [];
  const segments = [];

  if (eocdOffset === -1) {
    // Try raw pickle fallback
    const head = await readSlice(0, Math.min(totalBytes, 262144));
    const res = disassemblePickle(head, filename);
    findings.push(...res.findings);
    opcodeTrace.push(...res.opcodeTrace);
    return finalizeResult({
      detectedFormat: "Raw Python Pickle Checkpoint",
      findings,
      passedChecks,
      segments: [{ label: "Pickle Stream", offset: 0, size: head.length, status: findings.length ? "danger" : "safe", detail: `${res.opcodeTrace.length} opcodes` }],
      headerSha256: sha256Hex(head),
      opcodeTrace,
      bytesRead: head.length,
      totalBytes,
      modelName: filename,
    });
  }

  const cdSize = dvTail.getUint32(eocdOffset + 12, true);
  const cdOffset = dvTail.getUint32(eocdOffset + 16, true);
  const cdBuf = await readSlice(cdOffset, Math.min(totalBytes, cdOffset + cdSize));
  bytesRead += cdBuf.length;
  const dvCd = new DataView(cdBuf.buffer, cdBuf.byteOffset, cdBuf.byteLength);
  const dec = new TextDecoder();

  let p = 0;
  const pklEntries = [];
  let storageBytes = 0;
  while (p + 46 <= cdBuf.length && dvCd.getUint32(p, true) === 0x02014b50) {
    const method = dvCd.getUint16(p + 10, true);
    const compSize = dvCd.getUint32(p + 20, true);
    const uncompSize = dvCd.getUint32(p + 24, true);
    const nameLen = dvCd.getUint16(p + 28, true);
    const extraLen = dvCd.getUint16(p + 30, true);
    const commentLen = dvCd.getUint16(p + 32, true);
    const localHeaderOffset = dvCd.getUint32(p + 42, true);
    const entryName = dec.decode(cdBuf.subarray(p + 46, p + 46 + nameLen));
    p += 46 + nameLen + extraLen + commentLen;

    if (entryName.endsWith(".pkl") || entryName.endsWith("pickle")) {
      pklEntries.push({ entryName, method, compSize, uncompSize, localHeaderOffset });
    } else {
      storageBytes += compSize;
    }
  }

  for (const entry of pklEntries) {
    const lfh = await readSlice(entry.localHeaderOffset, Math.min(totalBytes, entry.localHeaderOffset + 30));
    bytesRead += lfh.length;
    const dvLfh = new DataView(lfh.buffer, lfh.byteOffset, lfh.byteLength);
    const fnLen = dvLfh.getUint16(26, true);
    const exLen = dvLfh.getUint16(28, true);
    const dataOffset = entry.localHeaderOffset + 30 + fnLen + exLen;
    const rawEntry = await readSlice(dataOffset, Math.min(totalBytes, dataOffset + entry.compSize));
    bytesRead += rawEntry.length;

    let pklBytes = rawEntry;
    if (entry.method === 8) {
      pklBytes = await inflateRawBytes(rawEntry);
    }

    const res = disassemblePickle(pklBytes, entry.entryName);
    findings.push(...res.findings);
    opcodeTrace.push(...res.opcodeTrace);
    segments.push({
      label: entry.entryName,
      offset: dataOffset,
      size: entry.compSize,
      status: res.findings.length ? "danger" : "safe",
      detail: `Pickle v${res.protocol} (${res.opcodeTrace.length} ops)`,
    });
  }

  if (storageBytes > 0) {
    segments.push({
      label: "Tensor Storage Blobs",
      offset: 0,
      size: storageBytes,
      status: "neutral",
      detail: "Skipped zero-download",
    });
  }
  segments.push({
    label: "ZIP Central Directory",
    offset: cdOffset,
    size: cdSize,
    status: "safe",
    detail: `${pklEntries.length} pickle archive(s)`,
  });

  if (findings.length === 0) {
    passedChecks.push({
      id: "MX-PASS-PKL",
      title: "No dangerous Pickle RCE globals resolved",
      detail: `Static VM disassembled ${opcodeTrace.length} opcodes across ${pklEntries.length} pickle entries safely.`,
    });
  }

  return finalizeResult({
    detectedFormat: "PyTorch ZIP Checkpoint (.pt/.pth)",
    findings,
    passedChecks,
    segments,
    headerSha256: sha256Hex(cdBuf),
    metadata: { pickleEntries: pklEntries.length },
    opcodeTrace,
    bytesRead,
    totalBytes,
    modelName: filename,
  });
}

async function analyzeOnnx(readSlice, totalBytes, filename) {
  const head = await readSlice(0, Math.min(totalBytes, 512 * 1024));
  const text = new TextDecoder("utf-8", { fatal: false }).decode(head);
  const findings = [];
  const passedChecks = [];

  // Scan decoded strings from ONNX protobuf wire payloads for path traversal & custom opsets
  const traversalMatch = text.match(/(?:\.\.\/|\.\.\\|\/etc\/|\/root\/|~\/\.ssh)[^\x00-\x1f"']{0,80}/);
  if (traversalMatch) {
    findings.push({
      id: "MX-008",
      severity: "critical",
      title: `ONNX external_data path traversal sequence "${traversalMatch[0]}"`,
      description: "TensorProto.external_data location references parent directory traversal or absolute host paths.",
      exploit: "CVE-2024-5187 / CVE-2022-25882 class: loading or inspecting external tensor paths leaks or overwrites arbitrary files outside the model directory.",
      remediation: "Ensure all external_data locations are strictly relative filenames inside the model folder.",
      controls: ["CVE-2024-5187", "CWE-22"],
      lineStart: 1,
      lineEnd: 1,
      resource: filename,
    });
  } else {
    passedChecks.push({
      id: "MX-PASS-ONNX",
      title: "ONNX wire header clear of external_data path traversal",
      detail: "Inspected ONNX protobuf metadata without loading tensor raw_data.",
    });
  }

  return finalizeResult({
    detectedFormat: "ONNX Protobuf Graph",
    findings,
    passedChecks,
    segments: [
      { label: "ONNX Graph Header", offset: 0, size: head.length, status: findings.length ? "danger" : "safe", detail: "Protobuf metadata scan" },
      ...(totalBytes > head.length ? [{ label: "Remaining Weights", offset: head.length, size: totalBytes - head.length, status: "neutral", detail: "Skipped" }] : []),
    ],
    headerSha256: sha256Hex(head),
    bytesRead: head.length,
    totalBytes,
    modelName: filename,
  });
}

export function analyzeModelText(rawText, filename = "hf-repo-bundle.json") {
  const trimmed = String(rawText || "").trim();
  const totalBytes = new TextEncoder().encode(rawText || "").length;
  const findings = [];
  const passedChecks = [];
  let metadata = {};
  let chatTemplate = null;

  if (!trimmed) {
    return {
      tool: "modelxray",
      version: "0.1.0",
      valid: false,
      parseError: "Empty input. Drop a binary model file (.safetensors, .gguf, .pt, .onnx) or paste HuggingFace JSON/Python.",
      score: 0,
      summary: { critical: 0, high: 0, medium: 0, low: 0, passed: 0 },
      detectedFormat: "Empty",
      findings: [],
      passedChecks: [],
      graph: { kind: "anatomy", nodes: [], edges: [], segments: [] },
      extras: { telemetryBytes: buildTelemetry(0, 0), opcodeTrace: [] },
    };
  }

  try {
    const doc = JSON.parse(trimmed);
    const config = doc["config.json"] || (doc.auto_map || doc.architectures ? doc : null);
    const tokConfig = doc["tokenizer_config.json"] || (doc.chat_template ? doc : null);
    const modelingCode = doc["modeling_custom.py"] || doc["modeling.py"] || null;

    if (config?.auto_map) {
      findings.push({
        id: "MX-005",
        severity: "high",
        title: "HuggingFace config.json defines auto_map requiring trust_remote_code=True",
        description: `Model delegates architecture loading to external Python modules: ${Object.values(config.auto_map).join(", ")}.`,
        exploit: "Loading this model in transformers/vLLM with trust_remote_code=True executes arbitrary Python code bundled in the repository.",
        remediation: "Audit every referenced modeling_*.py module or restrict inference fleets to built-in native model architectures.",
        controls: ["MITRE ATLAS AML.T0010", "OWASP ML06", "CWE-94"],
        lineStart: 1,
        lineEnd: 1,
        resource: "config.json:auto_map",
      });
    } else if (config) {
      passedChecks.push({
        id: "MX-PASS-AUTOMAP",
        title: "Native model architecture (no auto_map)",
        detail: "Does not require trust_remote_code=True.",
      });
    }

    if (tokConfig?.chat_template) {
      chatTemplate = tokConfig.chat_template;
      findings.push(...analyzeJinjaTemplate(chatTemplate, "tokenizer_config.json"));
    }

    if (modelingCode) {
      const dangerousPy = /(?:subprocess\.|os\.system|os\.popen|\beval\(|\bexec\(|base64\.b64decode|urllib\.request|requests\.post)/g;
      const hits = [...String(modelingCode).matchAll(dangerousPy)].map((m) => m[0]);
      if (hits.length > 0) {
        findings.push({
          id: "MX-006",
          severity: "critical",
          title: `Malicious or unsafe Python primitives in modeling_*.py (${[...new Set(hits)].join(", ")})`,
          description: `Custom model code executes OS/eval/obfuscation/network operations during import or forward pass.`,
          exploit: "Running trust_remote_code=True grants immediate RCE and secret exfiltration in training/inference containers.",
          remediation: "Quarantine repository and block trust_remote_code=True in model admission policies.",
          controls: ["MITRE ATLAS AML.T0010", "CWE-94"],
          lineStart: 1,
          lineEnd: 1,
          resource: "modeling_*.py",
        });
      }
    }

    metadata = {
      architecture: config?.architectures?.[0] || config?.model_type || "huggingface-bundle",
      name: doc.name || filename,
    };

    return finalizeResult({
      detectedFormat: "HuggingFace Model Repo Metadata",
      findings,
      passedChecks,
      segments: [
        { label: "config.json", offset: 0, size: Math.floor(totalBytes * 0.4), status: config?.auto_map ? "warn" : "safe", detail: config?.auto_map ? "auto_map present" : "native arch" },
        { label: "tokenizer_config.json", offset: Math.floor(totalBytes * 0.4), size: Math.floor(totalBytes * 0.4), status: findings.some((f) => f.id === "MX-003") ? "danger" : "safe", detail: chatTemplate ? "chat_template" : "none" },
        { label: "modeling_*.py", offset: Math.floor(totalBytes * 0.8), size: Math.ceil(totalBytes * 0.2), status: findings.some((f) => f.id === "MX-006") ? "danger" : "neutral", detail: modelingCode ? "Python code" : "not attached" },
      ],
      headerSha256: sha256Hex(trimmed),
      metadata,
      chatTemplate,
      bytesRead: totalBytes,
      totalBytes,
      modelName: filename,
      inspectedTextSummary: trimmed,
    });
  } catch {
    // Plain Jinja2 or Python file input
    if (trimmed.includes("{{") || trimmed.includes("{%")) {
      findings.push(...analyzeJinjaTemplate(trimmed, filename));
      return finalizeResult({
        detectedFormat: "Jinja2 chat_template",
        findings,
        passedChecks,
        segments: [{ label: "chat_template", offset: 0, size: totalBytes, status: findings.length ? "danger" : "safe", detail: `${totalBytes}B` }],
        headerSha256: sha256Hex(trimmed),
        chatTemplate: trimmed,
        bytesRead: totalBytes,
        totalBytes,
        modelName: filename,
        inspectedTextSummary: trimmed,
      });
    }
    if (/(?:subprocess|os\.system|eval\(|exec\(|base64)/.test(trimmed)) {
      findings.push({
        id: "MX-006",
        severity: "critical",
        title: "Unsafe execution primitives in Python model code",
        description: "Detected subprocess/os.system/eval/exec/base64 patterns.",
        exploit: "Executes arbitrary commands when loaded via trust_remote_code=True.",
        remediation: "Do not load untrusted Python model code in inference/training environments.",
        controls: ["CWE-94"],
        lineStart: 1,
        lineEnd: 1,
        resource: filename,
      });
      return finalizeResult({
        detectedFormat: "Python Model Module",
        findings,
        passedChecks,
        segments: [{ label: filename, offset: 0, size: totalBytes, status: "danger", detail: "Static Python scan" }],
        headerSha256: sha256Hex(trimmed),
        bytesRead: totalBytes,
        totalBytes,
        modelName: filename,
        inspectedTextSummary: trimmed,
      });
    }
    return {
      tool: "modelxray",
      version: "0.1.0",
      valid: false,
      parseError: "Input is not valid JSON, Jinja2 template, or recognized binary model header.",
      score: 0,
      summary: { critical: 0, high: 0, medium: 0, low: 0, passed: 0 },
      detectedFormat: "Unrecognized Input",
      findings: [],
      passedChecks: [],
      graph: { kind: "anatomy", nodes: [], edges: [], segments: [] },
      extras: { telemetryBytes: buildTelemetry(totalBytes, totalBytes), opcodeTrace: [] },
    };
  }
}

export async function analyzeFileSlice(readSlice, totalBytes, filename = "model.bin") {
  const probe = await readSlice(0, Math.min(8, totalBytes));
  const lower = filename.toLowerCase();

  // Check GGUF magic "GGUF" (0x47, 0x47, 0x55, 0x46)
  if (probe.length >= 4 && probe[0] === 0x47 && probe[1] === 0x47 && probe[2] === 0x55 && probe[3] === 0x46) {
    return analyzeGguf(readSlice, totalBytes, filename);
  }
  // Check ZIP magic "PK\x03\x04" or PyTorch extension
  if ((probe.length >= 4 && probe[0] === 0x50 && probe[1] === 0x4b) || lower.endsWith(".pt") || lower.endsWith(".pth") || lower.endsWith(".pkl")) {
    return analyzePyTorchZip(readSlice, totalBytes, filename);
  }
  if (lower.endsWith(".onnx")) {
    return analyzeOnnx(readSlice, totalBytes, filename);
  }
  if (lower.endsWith(".safetensors") || (probe.length >= 8 && (probe[0] !== 0x7b))) {
    // Check if header len looks plausible for Safetensors
    const dv = new DataView(probe.buffer, probe.byteOffset, probe.byteLength);
    const headerLen = Number(dv.getBigUint64(0, true));
    if (headerLen > 2 && headerLen < 100 * 1024 * 1024 && 8 + headerLen <= totalBytes) {
      return analyzeSafetensors(readSlice, totalBytes, filename);
    }
  }

  // Fallback to text inspection
  const full = await readSlice(0, Math.min(totalBytes, 512 * 1024));
  return analyzeModelText(new TextDecoder().decode(full), filename);
}

export async function analyzeBuffer(uint8Array, filename = "model.bin") {
  const bytes = uint8Array instanceof Uint8Array ? uint8Array : new Uint8Array(uint8Array);
  return analyzeFileSlice(
    async (start, end) => bytes.subarray(start, Math.min(bytes.length, end)),
    bytes.length,
    filename
  );
}

export async function analyzeBrowserFile(file) {
  return analyzeFileSlice(
    async (start, end) => new Uint8Array(await file.slice(start, end).arrayBuffer()),
    file.size,
    file.name
  );
}
