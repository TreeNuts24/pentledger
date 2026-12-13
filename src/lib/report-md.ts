import type { ScoredFinding } from "./filters";
import type { Engagement } from "./types";

export function reportToMarkdown(engagement: Engagement, findings: ScoredFinding[]): string {
  const lines: string[] = [];
  lines.push(`# Penetration test report: ${engagement.targetName}`);
  lines.push("");
  lines.push(`**Client:** ${engagement.client}`);
  lines.push(`**Assessment:** ${engagement.assessmentType}`);
  lines.push(`**Window:** ${engagement.windowStart} to ${engagement.windowEnd}`);
  lines.push(`**Prepared by:** ${engagement.tester}, ${engagement.testerFirm}`);
  lines.push(`**Classification:** ${engagement.confidentiality}`);
  lines.push("");
  lines.push("## Findings summary");
  lines.push("");
  lines.push("| ID | Title | Severity | CVSS | CWE | Status |");
  lines.push("| --- | --- | --- | --- | --- | --- |");
  for (const finding of findings) {
    const score = finding.score === null ? "n/a" : finding.score.toFixed(1);
    lines.push(
      `| ${finding.id} | ${finding.title.replace(/\|/g, "/")} | ${finding.severity} | ${score} | ${finding.cwe} | ${finding.status} |`,
    );
  }
  lines.push("");
  for (const finding of findings) {
    lines.push(`## ${finding.id} ${finding.title}`);
    lines.push("");
    lines.push(`- Severity: ${finding.severity}`);
    lines.push(`- CVSS 3.1: ${finding.vector31 ?? "Not scored (informational)"}`);
    if (finding.vector40) lines.push(`- CVSS 4.0 (supplementary): ${finding.vector40}`);
    lines.push(`- CWE: ${finding.cwe} ${finding.cweName}`);
    lines.push(`- OWASP 2021: ${finding.owasp2021}`);
    lines.push(`- OWASP 2025: ${finding.owasp2025}`);
    lines.push(`- WSTG: ${finding.wstg}`);
    lines.push(`- Assets: ${finding.assets.join(", ")}`);
    lines.push(`- Status: ${finding.status}`);
    lines.push(`- Owner: ${finding.ownerRole}`);
    lines.push(`- Discovered: ${finding.discovered}`);
    if (finding.targetDate) lines.push(`- Target date: ${finding.targetDate}`);
    lines.push("");
    lines.push(finding.summary);
    lines.push("");
    lines.push(`**What this means for the business:** ${finding.businessImpact}`);
    lines.push("");
    lines.push("### Technical description");
    lines.push("");
    lines.push(finding.technical);
    lines.push("");
    lines.push("### Reproduction (sanitized)");
    lines.push("");
    lines.push(finding.reproduction);
    lines.push("");
    lines.push("### Remediation");
    lines.push("");
    lines.push(`- Short term: ${finding.remediationShort}`);
    lines.push(`- Long term: ${finding.remediationLong}`);
    lines.push("");
    if (finding.retestNotes) {
      lines.push("### Retest");
      lines.push("");
      lines.push(finding.retestNotes);
      lines.push("");
    }
  }
  return lines.join("\n");
}
