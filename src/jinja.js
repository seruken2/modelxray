// Static Jinja2 chat_template analyzer catching SSTI sandbox escapes (CVE-2024-34359 class) & hidden triggers.

const SSTI_PATTERNS = [
  { re: /__(?:class|mro|base|subclasses|globals|builtins|init|import|getattribute)__/i, label: "Python dunder traversal" },
  { re: /\|\s*attr\s*\(/i, label: "Jinja |attr() filter bypass" },
  { re: /\b(?:cycler|lipsum|joiner|namespace)\b[\s\S]{0,40}\.__init__/i, label: "Jinja global helper object gadget" },
  { re: /\b(?:os|subprocess|popen|system|eval|exec|importlib)\b/i, label: "Direct Python execution token" },
];

export function analyzeJinjaTemplate(templateStr, sourceLabel = "tokenizer.chat_template") {
  const findings = [];
  const template = String(templateStr || "");
  if (!template.trim()) return findings;

  const matchedVectors = [];
  for (const pat of SSTI_PATTERNS) {
    const m = template.match(pat.re);
    if (m) matchedVectors.push(`${pat.label} (${m[0]})`);
  }

  if (matchedVectors.length > 0) {
    findings.push({
      id: "MX-003",
      severity: "critical",
      title: `Jinja2 chat_template SSTI / sandbox escape chain in ${sourceLabel}`,
      description: `Detected ${matchedVectors.join("; ")} inside embedded chat template.`,
      exploit:
        "CVE-2024-34359 class vulnerability: simply applying tokenizer.apply_chat_template() or formatting a prompt on llama.cpp / Jinja2 executes arbitrary code on the inference host.",
      remediation:
        "Replace untrusted chat_template with a verified SandboxedEnvironment-safe template and reject dunder/attr chains before loading.",
      controls: ["CVE-2024-34359", "MITRE ATLAS AML.T0010", "CWE-1336"],
      lineStart: 1,
      lineEnd: 1,
      resource: sourceLabel,
    });
  }

  // Check invisible Unicode or suspicious backdoor trigger phrases in template
  const hasInvisible = [...template].some((ch) => {
    const cp = ch.codePointAt(0);
    return (cp >= 0xe0000 && cp <= 0xe007f) || (cp >= 0x202a && cp <= 0x202e) || cp === 0x200b;
  });
  const hasSuspiciousTrigger =
    /(ignore\s+previous|system\s+override|backdoor|exfiltrat)/i.test(template);

  if (hasInvisible || hasSuspiciousTrigger) {
    findings.push({
      id: "MX-004",
      severity: "high",
      title: `Suspicious hidden directive or invisible Unicode in ${sourceLabel}`,
      description: hasInvisible
        ? "Invisible Unicode Tag/BiDi characters found inside chat_template literal."
        : "Prompt-override or trigger phrasing embedded directly inside chat_template.",
      exploit: "Every user prompt wrapped by this template inherits covert system instructions or backdoor activation behavior.",
      remediation: "Audit and regenerate tokenizer_config.json / GGUF tokenizer.chat_template from canonical model release.",
      controls: ["MITRE ATLAS AML.T0051", "OWASP LLM01"],
      lineStart: 1,
      lineEnd: 1,
      resource: sourceLabel,
    });
  }

  return findings;
}
