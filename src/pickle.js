// Pure static Python Pickle bytecode disassembler & RCE/gadget detector (Protocols 0–5).
// Never executes serialized payloads; performs abstract stack & memo resolution.

const DIRECT_RCE_MODULES = new Set([
  "os",
  "posix",
  "nt",
  "subprocess",
  "commands",
  "pty",
  "ctypes",
  "marshal",
  "types",
]);

const DIRECT_RCE_CALLS = new Set([
  "builtins.eval",
  "builtins.exec",
  "builtins.compile",
  "builtins.__import__",
  "__builtin__.eval",
  "__builtin__.exec",
  "__builtin__.__import__",
  "os.system",
  "os.popen",
  "posix.system",
  "posix.popen",
  "nt.system",
  "subprocess.Popen",
  "subprocess.run",
  "subprocess.call",
  "subprocess.check_output",
  "runpy.run_module",
  "runpy.run_path",
]);

const GADGET_CALLS = new Set([
  "operator.attrgetter",
  "operator.methodcaller",
  "builtins.getattr",
  "__builtin__.getattr",
  "importlib.import_module",
  "codecs.decode",
  "webbrowser.open",
  "pip.main",
  "torch.hub.load",
  "torch.serialization.load",
  "socket.socket",
]);

export function disassemblePickle(bytes, entryName = "data.pkl") {
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const dec = new TextDecoder("utf-8", { fatal: false });
  const len = bytes.length;

  let pos = 0;
  let protocol = 0;
  const stack = [];
  const memo = new Map();
  let memoCounter = 0;
  const trace = [];
  const findings = [];
  const globalsResolved = [];
  const MARK = Symbol("MARK");

  const readLine = () => {
    const start = pos;
    while (pos < len && bytes[pos] !== 0x0a) pos++;
    const str = dec.decode(bytes.subarray(start, pos));
    if (pos < len && bytes[pos] === 0x0a) pos++;
    return str;
  };

  const popToMark = () => {
    const items = [];
    while (stack.length > 0) {
      const v = stack.pop();
      if (v === MARK) break;
      items.push(v);
    }
    return items.reverse();
  };

  const checkGlobalRisk = (modName, attrName, offset) => {
    const fq = `${modName}.${attrName}`;
    globalsResolved.push(fq);
    if (DIRECT_RCE_CALLS.has(fq) || DIRECT_RCE_MODULES.has(modName)) {
      findings.push({
        id: "MX-001",
        severity: "critical",
        title: `Direct Pickle RCE opcode invoking ${fq} in ${entryName}`,
        description: `Static Pickle VM resolved global "${fq}" at byte offset 0x${offset.toString(16)}.`,
        exploit: `Loading this checkpoint via torch.load(..., weights_only=False) or pickle.load() immediately executes arbitrary OS/Python code via ${fq}.`,
        remediation: "Reject .pt/.pth/.pkl checkpoints or convert weights safely to .safetensors; enforce weights_only=True in PyTorch.",
        controls: ["MITRE ATLAS AML.T0010", "CWE-502"],
        lineStart: 1,
        lineEnd: 1,
        resource: `${entryName} @ 0x${offset.toString(16)}`,
      });
    } else if (GADGET_CALLS.has(fq)) {
      findings.push({
        id: "MX-002",
        severity: "critical",
        title: `Pickle sandbox-evasion gadget ${fq} in ${entryName}`,
        description: `Static Pickle VM detected bypass gadget "${fq}" used to evade naive module blocklists.`,
        exploit: "Chains attribute lookups or secondary loaders (operator.attrgetter, importlib, torch.hub) into full arbitrary code execution.",
        remediation: "Quarantine artifact and convert model weights into a pure tensor format (.safetensors).",
        controls: ["CWE-502", "MITRE ATLAS AML.T0010"],
        lineStart: 1,
        lineEnd: 1,
        resource: `${entryName} @ 0x${offset.toString(16)}`,
      });
    }
  };

  let steps = 0;
  while (pos < len && steps < 5000) {
    steps++;
    const offset = pos;
    const op = bytes[pos++];

    if (op === 0x80) {
      // PROTO
      protocol = bytes[pos++] ?? 0;
      trace.push({ offset, op: "PROTO", arg: `v${protocol}` });
    } else if (op === 0x95) {
      // FRAME (8 bytes LE)
      const frameLen = pos + 8 <= len ? Number(dv.getBigUint64(pos, true)) : 0;
      pos += 8;
      trace.push({ offset, op: "FRAME", arg: `${frameLen}B` });
    } else if (op === 0x2e) {
      // STOP '.'
      trace.push({ offset, op: "STOP", arg: "" });
      break;
    } else if (op === 0x28) {
      // MARK '('
      stack.push(MARK);
      trace.push({ offset, op: "MARK", arg: "" });
    } else if (op === 0x8c) {
      // SHORT_BINUNICODE
      const n = bytes[pos++] ?? 0;
      const s = dec.decode(bytes.subarray(pos, pos + n));
      pos += n;
      stack.push(s);
      trace.push({ offset, op: "SHORT_BINUNICODE", arg: JSON.stringify(s) });
    } else if (op === 0x58 || op === 0x8d) {
      // BINUNICODE (4-byte LE) or BINUNICODE8 (8-byte)
      let n = 0;
      if (op === 0x58 && pos + 4 <= len) {
        n = dv.getUint32(pos, true);
        pos += 4;
      } else if (pos + 8 <= len) {
        n = Number(dv.getBigUint64(pos, true));
        pos += 8;
      }
      const s = dec.decode(bytes.subarray(pos, Math.min(len, pos + n)));
      pos += n;
      stack.push(s);
      trace.push({ offset, op: "BINUNICODE", arg: JSON.stringify(s.slice(0, 60)) });
    } else if (op === 0x54 || op === 0x55) {
      // BINSTRING (4B) / SHORT_BINSTRING (1B)
      let n = 0;
      if (op === 0x55) n = bytes[pos++] ?? 0;
      else if (pos + 4 <= len) {
        n = dv.getInt32(pos, true);
        pos += 4;
      }
      const s = dec.decode(bytes.subarray(pos, Math.min(len, pos + n)));
      pos += n;
      stack.push(s);
      trace.push({ offset, op: "BINSTRING", arg: JSON.stringify(s.slice(0, 60)) });
    } else if (op === 0x4b) {
      // BININT1
      const v = bytes[pos++] ?? 0;
      stack.push(v);
      trace.push({ offset, op: "BININT1", arg: String(v) });
    } else if (op === 0x4d) {
      // BININT2
      const v = pos + 2 <= len ? dv.getUint16(pos, true) : 0;
      pos += 2;
      stack.push(v);
      trace.push({ offset, op: "BININT2", arg: String(v) });
    } else if (op === 0x4a) {
      // BININT
      const v = pos + 4 <= len ? dv.getInt32(pos, true) : 0;
      pos += 4;
      stack.push(v);
      trace.push({ offset, op: "BININT", arg: String(v) });
    } else if (op === 0x4e) {
      // NONE 'N'
      stack.push(null);
      trace.push({ offset, op: "NONE", arg: "" });
    } else if (op === 0x88) {
      stack.push(true);
      trace.push({ offset, op: "NEWTRUE", arg: "" });
    } else if (op === 0x89) {
      stack.push(false);
      trace.push({ offset, op: "NEWFALSE", arg: "" });
    } else if (op === 0x94) {
      // MEMOIZE
      const top = stack[stack.length - 1];
      memo.set(memoCounter, top);
      trace.push({ offset, op: "MEMOIZE", arg: `#${memoCounter} <- ${JSON.stringify(top)}` });
      memoCounter++;
    } else if (op === 0x71 || op === 0x72) {
      // BINPUT (1B) / LONG_BINPUT (4B)
      const slot = op === 0x71 ? bytes[pos++] ?? 0 : (pos + 4 <= len ? dv.getUint32(pos, true) : 0);
      if (op === 0x72) pos += 4;
      const top = stack[stack.length - 1];
      memo.set(slot, top);
      trace.push({ offset, op: "BINPUT", arg: `#${slot}` });
    } else if (op === 0x68 || op === 0x6a) {
      // BINGET / LONG_BINGET
      const slot = op === 0x68 ? bytes[pos++] ?? 0 : (pos + 4 <= len ? dv.getUint32(pos, true) : 0);
      if (op === 0x6a) pos += 4;
      const val = memo.get(slot);
      stack.push(val);
      trace.push({ offset, op: "BINGET", arg: `#${slot} -> ${JSON.stringify(val)}` });
    } else if (op === 0x63) {
      // GLOBAL 'c' (protocol 0-2: module\nname\n)
      const mod = readLine();
      const attr = readLine();
      const label = `<global ${mod}.${attr}>`;
      stack.push(label);
      trace.push({ offset, op: "GLOBAL", arg: `${mod}.${attr}`, dangerous: DIRECT_RCE_MODULES.has(mod) || DIRECT_RCE_CALLS.has(`${mod}.${attr}`) || GADGET_CALLS.has(`${mod}.${attr}`) });
      checkGlobalRisk(mod, attr, offset);
    } else if (op === 0x93) {
      // STACK_GLOBAL (protocol 4+: pops attr then mod)
      const attr = String(stack.pop() ?? "?");
      const mod = String(stack.pop() ?? "?");
      const label = `<global ${mod}.${attr}>`;
      stack.push(label);
      trace.push({ offset, op: "STACK_GLOBAL", arg: `${mod}.${attr}`, dangerous: DIRECT_RCE_MODULES.has(mod) || DIRECT_RCE_CALLS.has(`${mod}.${attr}`) || GADGET_CALLS.has(`${mod}.${attr}`) });
      checkGlobalRisk(mod, attr, offset);
    } else if (op === 0x85 || op === 0x86 || op === 0x87) {
      // TUPLE1, TUPLE2, TUPLE3
      const count = op - 0x84;
      const items = stack.splice(Math.max(0, stack.length - count), count);
      stack.push(items);
      trace.push({ offset, op: `TUPLE${count}`, arg: JSON.stringify(items).slice(0, 64) });
    } else if (op === 0x29) {
      // EMPTY_TUPLE ')'
      stack.push([]);
      trace.push({ offset, op: "EMPTY_TUPLE", arg: "" });
    } else if (op === 0x74) {
      // TUPLE 't'
      const items = popToMark();
      stack.push(items);
      trace.push({ offset, op: "TUPLE", arg: `[${items.length}]` });
    } else if (op === 0x5d) {
      // EMPTY_LIST ']'
      stack.push([]);
      trace.push({ offset, op: "EMPTY_LIST", arg: "" });
    } else if (op === 0x7d) {
      // EMPTY_DICT '}'
      stack.push({});
      trace.push({ offset, op: "EMPTY_DICT", arg: "" });
    } else if (op === 0x52) {
      // REDUCE 'R'
      const args = stack.pop();
      const fn = stack.pop();
      const callStr = `${fn}(${JSON.stringify(args).slice(0, 50)})`;
      stack.push(callStr);
      trace.push({ offset, op: "REDUCE", arg: callStr, dangerous: String(fn).includes("<global ") });
    } else if (op === 0x62) {
      // BUILD 'b'
      const state = stack.pop();
      const obj = stack.pop();
      stack.push(obj);
      trace.push({ offset, op: "BUILD", arg: JSON.stringify(state).slice(0, 50) });
    } else if (op === 0x81 || op === 0x92) {
      // NEWOBJ / NEWOBJ_EX
      if (op === 0x92) stack.pop();
      const args = stack.pop();
      const cls = stack.pop();
      stack.push(`${cls}(${JSON.stringify(args).slice(0, 40)})`);
      trace.push({ offset, op: op === 0x81 ? "NEWOBJ" : "NEWOBJ_EX", arg: String(cls) });
    } else if (op === 0x69) {
      // INST 'i'
      const mod = readLine();
      const attr = readLine();
      popToMark();
      stack.push(`<inst ${mod}.${attr}>`);
      trace.push({ offset, op: "INST", arg: `${mod}.${attr}`, dangerous: true });
      checkGlobalRisk(mod, attr, offset);
    } else if (op === 0x6f) {
      // OBJ 'o'
      const items = popToMark();
      stack.push(`<obj ${items[0]}>`);
      trace.push({ offset, op: "OBJ", arg: String(items[0] || "") });
    } else {
      // Unknown or trailing opcode — advance cleanly if printable or stop gracefully
      trace.push({ offset, op: `OP_0x${op.toString(16)}`, arg: "" });
    }
  }

  return {
    entryName,
    protocol,
    globalsResolved,
    opcodeTrace: trace.slice(0, 80),
    findings,
  };
}
