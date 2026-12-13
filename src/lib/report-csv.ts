import type { ScoredFinding } from "./filters";

function cell(value: string): string {
  if (/[",\n]/.test(value)) return `"${value.replace(/"/g, '""')}"`;
  return value;
}

export function findingsToCsv(findings: ScoredFinding[]): string {
  const header = ["id", "title", "severity", "cvss", "cwe", "owasp2021", "owasp2025", "asset", "status"];
  const rows = findings.map((finding) =>
    [
      finding.id,
      finding.title,
      finding.severity,
      finding.score === null ? "" : finding.score.toFixed(1),
      finding.cwe,
      finding.owasp2021,
      finding.owasp2025,
      finding.assets.join("; "),
      finding.status,
    ]
      .map((value) => cell(String(value)))
      .join(","),
  );
  return [header.join(","), ...rows].join("\n");
}
