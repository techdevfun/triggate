import {
  SIGNAL_DESCRIPTIONS,
  SIGNAL_NAMES,
  type ScanResult,
  type SignalId,
} from "./types.js";

export const VERSION = "0.1.0";

export function renderHuman(result: ScanResult, target: string): string {
  const lines: string[] = [];
  lines.push(`triggate ${VERSION} - dormant-trigger audit of ${target}`);
  lines.push(
    `Verdict: ${result.verdict} (score ${result.score}, exit ${result.exitCode})`,
  );
  lines.push(
    `Scanned ${result.scannedFiles} file(s), skipped ${result.skippedFiles}. ` +
      `Active findings: ${result.findings.length}, suppressed by allowlist: ${result.suppressed.length}.`,
  );
  lines.push("");
  if (result.findings.length === 0) {
    lines.push("No active findings.");
  } else {
    for (const f of result.findings) {
      const fn = f.functionName ? ` in ${f.functionName}()` : "";
      lines.push(`[${f.signal}] ${f.file}:${f.line}${fn} ${f.name} (weight ${f.weight})`);
      lines.push(`     ${f.detail}`);
      lines.push(`     ${f.evidence}`);
    }
  }
  if (result.suppressed.length > 0) {
    lines.push("");
    lines.push("Suppressed by allowlist (reason and expiry on record):");
    for (const f of result.suppressed) {
      lines.push(
        `[${f.signal}] ${f.file}:${f.line} ${f.name} - "${f.allowlistReason}" until ${f.allowlistExpires}`,
      );
    }
  }
  for (const warning of result.warnings) {
    lines.push(`Warning: ${warning}`);
  }
  lines.push("");
  lines.push(result.explanation);
  lines.push(
    "Static pattern audit only: not proof of malice or safety. See README honest limits.",
  );
  return lines.join("\n");
}

export function renderJson(result: ScanResult, target: string): string {
  return JSON.stringify(
    {
      tool: "triggate",
      version: VERSION,
      target,
      verdict: result.verdict,
      score: result.score,
      exitCode: result.exitCode,
      scannedFiles: result.scannedFiles,
      skippedFiles: result.skippedFiles,
      bySignal: result.bySignal,
      findings: result.findings,
      suppressed: result.suppressed,
      warnings: result.warnings,
      explanation: result.explanation,
    },
    null,
    2,
  );
}

export function renderSarif(result: ScanResult, target: string): string {
  const signalIds = Object.keys(SIGNAL_NAMES) as SignalId[];
  const sarif = {
    $schema:
      "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "triggate",
            version: VERSION,
            informationUri: "https://github.com/techdevfun/triggate",
            rules: signalIds.map((id) => ({
              id,
              name: SIGNAL_NAMES[id],
              shortDescription: { text: SIGNAL_NAMES[id] },
              fullDescription: { text: SIGNAL_DESCRIPTIONS[id] },
              help: { text: SIGNAL_DESCRIPTIONS[id] },
              properties: { tags: ["security", "dormant-trigger"] },
            })),
          },
        },
        results: result.findings.map((f) => ({
          ruleId: f.signal,
          level:
            result.verdict === "DENY" && f.signal !== "T7"
              ? "error"
              : f.signal === "T7"
                ? "note"
                : "warning",
          message: { text: `${f.name}: ${f.detail}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: {
                  startLine: f.line,
                  snippet: { text: f.evidence },
                },
              },
            },
          ],
          properties: {
            weight: f.weight,
            functionName: f.functionName,
            verdict: result.verdict,
            score: result.score,
          },
        })),
        properties: {
          target,
          verdict: result.verdict,
          score: result.score,
          scannedFiles: result.scannedFiles,
          suppressedCount: result.suppressed.length,
          explanation: result.explanation,
        },
      },
    ],
  };
  return JSON.stringify(sarif, null, 2);
}
