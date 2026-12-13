import { hasEnvironmental, parseCvss31, scoreCvss31 } from "./cvss31";
import type { Severity } from "./severity";
import { severityFromScore } from "./severity";
import type { Finding } from "./types";
import { isResidual } from "./workflow";

export interface DerivedScore {
  score: number | null;
  base: number | null;
  temporal: number | null;
  environmental: number | null;
  severity: Severity;
  vectorError: string | null;
}

export function deriveScore(vector31: string | null): DerivedScore {
  if (!vector31) {
    return { score: null, base: null, temporal: null, environmental: null, severity: "Info", vectorError: null };
  }
  const parsed = parseCvss31(vector31);
  if (!parsed.ok) {
    return {
      score: null,
      base: null,
      temporal: null,
      environmental: null,
      severity: "Info",
      vectorError: parsed.error,
    };
  }
  const scored = scoreCvss31(parsed.vector);
  if (!scored) {
    return {
      score: null,
      base: null,
      temporal: null,
      environmental: null,
      severity: "Info",
      vectorError: "Incomplete vector.",
    };
  }
  const useEnvironmental = hasEnvironmental(parsed.vector);
  const score = useEnvironmental ? scored.environmental : scored.base;
  return {
    score,
    base: scored.base,
    temporal: scored.temporal,
    environmental: scored.environmental,
    severity: severityFromScore(score),
    vectorError: null,
  };
}

export interface RiskSummary {
  rating: Severity;
  original: Severity;
  residualCounts: Record<Severity, number>;
  fixedCount: number;
  total: number;
  statement: string;
}

const EMPTY_COUNTS = (): Record<Severity, number> => ({
  Critical: 0,
  High: 0,
  Medium: 0,
  Low: 0,
  Info: 0,
  None: 0,
});

/**
 * Residual risk is the highest severity still open, in progress, or awaiting retest.
 * Fixed and accepted-risk findings stay in the original rating but do not set residual risk.
 * Count is reported beside the rating; it does not escalate a lower severity into a higher one.
 */
export function overallRisk(findings: { severity: Severity; status: Finding["status"] }[]): RiskSummary {
  const residualCounts = EMPTY_COUNTS();
  const originalCounts = EMPTY_COUNTS();
  let fixedCount = 0;
  for (const finding of findings) {
    originalCounts[finding.severity] += 1;
    if (finding.status === "Fixed") fixedCount += 1;
    if (isResidual(finding.status)) residualCounts[finding.severity] += 1;
  }
  const order: Severity[] = ["Critical", "High", "Medium", "Low", "Info", "None"];
  const rating = order.find((severity) => residualCounts[severity] > 0) ?? "None";
  const original = order.find((severity) => originalCounts[severity] > 0) ?? "None";
  const openBits = order
    .filter((severity) => residualCounts[severity] > 0 && severity !== "None")
    .map((severity) => `${residualCounts[severity]} ${severity}`);
  const statement =
    rating === "None"
      ? "No residual findings remain open."
      : `Residual risk is ${rating} because that is the highest severity still open, in progress, or awaiting retest${openBits.length ? ` (${openBits.join(", ")})` : ""}. Original assessment: ${original}.`;
  return { rating, original, residualCounts, fixedCount, total: findings.length, statement };
}

export function nextFindingId(findings: { id: string }[]): string {
  let max = 0;
  for (const finding of findings) {
    const match = /^F-(\d+)$/.exec(finding.id);
    if (match?.[1]) max = Math.max(max, Number(match[1]));
  }
  return `F-${String(max + 1).padStart(2, "0")}`;
}

export function retestDiff(finding: Finding, current: DerivedScore): string | null {
  const discovered = finding.statusHistory.find((event) => event.from === null);
  if (!discovered) return null;
  if (finding.status === "Fixed") {
    const original = current.base ?? current.score;
    return original === null ? "Informational → Retest: fixed" : `Original ${original.toFixed(1)} → Retest: fixed`;
  }
  return null;
}
