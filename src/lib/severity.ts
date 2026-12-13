export const SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Info", "None"] as const;

export type Severity = (typeof SEVERITY_ORDER)[number];

/** Qualitative scale from CVSS v3.1 / v4.0. Null means no score (informational). */
export function severityFromScore(score: number | null): Severity {
  if (score === null) return "Info";
  if (score <= 0) return "None";
  if (score < 4) return "Low";
  if (score < 7) return "Medium";
  if (score < 9) return "High";
  return "Critical";
}

export function severityRank(severity: Severity): number {
  return SEVERITY_ORDER.indexOf(severity);
}
