export function generateMlBom(result, modelName = "inspected-model") {
  const headerHash = result.extras?.headerSha256 || null;
  const meta = result.extras?.metadata || {};
  const properties = [
    { name: "seruken:modelxray:format", value: result.detectedFormat },
    { name: "seruken:modelxray:score", value: String(result.score) },
  ];

  if (result.extras?.telemetryBytes) {
    properties.push({
      name: "seruken:modelxray:bytesInspected",
      value: `${result.extras.telemetryBytes.bytesRead}/${result.extras.telemetryBytes.totalBytes}`,
    });
  }
  for (const [k, v] of Object.entries(meta)) {
    if (v !== undefined && v !== null && String(v).length < 240) {
      properties.push({ name: `model:metadata:${k}`, value: String(v) });
    }
  }

  const component = {
    type: "machine-learning-model",
    "bom-ref": `model-${modelName}`,
    name: meta.name || modelName,
    version: meta.version || "unversioned",
    modelCard: {
      modelParameters: {
        task: meta.architecture || "unknown",
        architectureFamily: meta.architecture || "unknown",
      },
    },
    properties,
  };

  if (headerHash) {
    component.hashes = [
      {
        alg: "SHA-256",
        content: headerHash,
      },
    ];
  }

  const vulnerabilities = (result.findings || []).map((f) => ({
    id: f.id,
    source: { name: "Seruken modelxray", url: "https://seruken.io/tools/modelxray" },
    ratings: [{ severity: f.severity, method: "other" }],
    description: `${f.title} — ${f.description}`,
    recommendation: f.remediation,
    cwes: (f.controls || [])
      .filter((c) => /^CWE-\d+$/.test(c))
      .map((c) => Number(c.replace("CWE-", ""))),
    affects: [{ ref: component["bom-ref"] }],
  }));

  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: `urn:uuid:seruken-${(headerHash || "000000000000").slice(0, 12)}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: {
        components: [
          {
            type: "application",
            name: "@seruken/modelxray",
            version: result.version || "0.1.0",
          },
        ],
      },
      component,
    },
    components: [component],
    vulnerabilities,
  };
}
