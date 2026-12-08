const LEVEL_MAP = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
};

export function toSarif(result, artifactUri = "model-artifact") {
  const uniqueRules = [];
  const seen = new Set();
  for (const f of result.findings || []) {
    if (seen.has(f.id)) continue;
    seen.add(f.id);
    uniqueRules.push({
      id: f.id,
      name: f.title,
      shortDescription: { text: f.title },
      fullDescription: { text: f.description },
      help: { text: `${f.exploit}\n\nRemediation: ${f.remediation}` },
      properties: { severity: f.severity, tags: f.controls || [] },
    });
  }

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "modelxray",
            version: result.version || "0.1.0",
            informationUri: "https://seruken.io/tools/modelxray",
            rules: uniqueRules,
          },
        },
        results: (result.findings || []).map((f) => ({
          ruleId: f.id,
          level: LEVEL_MAP[f.severity] || "warning",
          message: {
            text: `${f.title}: ${f.description} Remediation: ${f.remediation}`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: artifactUri },
                region: {
                  startLine: f.lineStart || 1,
                  endLine: f.lineEnd || f.lineStart || 1,
                },
              },
            },
          ],
          properties: {
            severity: f.severity,
            controls: f.controls || [],
            resource: f.resource || "",
          },
        })),
      },
    ],
  };
}

export function toMarkdown(result) {
  const s = result.summary || { critical: 0, high: 0, medium: 0, low: 0, passed: 0 };
  const tb = result.extras?.telemetryBytes;
  const lines = [
    `## modelxray Model Artifact Report`,
    ``,
    `- **Format:** ${result.detectedFormat}`,
    `- **Posture Score:** ${result.score}/100`,
    tb ? `- **Zero-Download Efficiency:** Inspected ${tb.bytesRead} bytes of ${tb.totalBytes} bytes total (${tb.ratioLabel})` : "",
    `- **Findings:** ${s.critical} Critical · ${s.high} High · ${s.medium} Medium · ${s.low} Low · ${s.passed} Passed`,
    ``,
  ].filter(Boolean);

  if (result.findings?.length) {
    lines.push(`| Severity | Rule | Finding | Target |`);
    lines.push(`|---|---|---|---|`);
    for (const f of result.findings) {
      lines.push(`| \`${f.severity.toUpperCase()}\` | \`${f.id}\` | ${f.title} | \`${f.resource || "header"}\` |`);
    }
    lines.push(``);
  }

  lines.push(`_Generated locally by @seruken/modelxray (zero bytes uploaded)._`);
  return lines.join("\n");
}
