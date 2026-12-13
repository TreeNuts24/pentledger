import type { Severity } from "./severity";
import { SEVERITY_ORDER } from "./severity";
import type { Finding, FindingStatus } from "./types";
import { STATUSES } from "./types";
import { isResidual, statusAsOf } from "./workflow";

export interface NamedCount {
  label: string;
  count: number;
}

export function severityDistribution(items: { severity: Severity }[]): NamedCount[] {
  return SEVERITY_ORDER.map((label) => ({
    label,
    count: items.filter((item) => item.severity === label).length,
  }));
}

export function statusDistribution(items: { status: FindingStatus }[]): NamedCount[] {
  return STATUSES.map((label) => ({
    label,
    count: items.filter((item) => item.status === label).length,
  }));
}

export interface HeatCell {
  likelihood: number;
  impact: number;
  ids: string[];
}

export function heatmap(findings: Finding[]): HeatCell[] {
  const cells: HeatCell[] = [];
  for (let likelihood = 1; likelihood <= 5; likelihood += 1) {
    for (let impact = 1; impact <= 5; impact += 1) {
      cells.push({
        likelihood,
        impact,
        ids: findings
          .filter((finding) => finding.likelihood === likelihood && finding.impact === impact)
          .map((finding) => finding.id),
      });
    }
  }
  return cells;
}

export interface ScoreBin {
  label: string;
  count: number;
}

export function scoreDistribution(items: { score: number | null }[]): ScoreBin[] {
  const bins: ScoreBin[] = [{ label: "Unscored", count: 0 }];
  for (let n = 0; n <= 10; n += 1) bins.push({ label: String(n), count: 0 });
  for (const item of items) {
    if (item.score === null) {
      const unscored = bins[0];
      if (unscored) unscored.count += 1;
      continue;
    }
    const bucket = item.score >= 10 ? 10 : Math.floor(item.score);
    const bin = bins[bucket + 1];
    if (bin) bin.count += 1;
  }
  return bins;
}

export interface BurndownPoint {
  date: string;
  remaining: number;
}

function eachDay(from: string, to: string): string[] {
  const days: string[] = [];
  const cursor = new Date(`${from}T00:00:00.000Z`);
  const end = new Date(`${to}T00:00:00.000Z`);
  while (cursor.getTime() <= end.getTime()) {
    days.push(cursor.toISOString().slice(0, 10));
    cursor.setUTCDate(cursor.getUTCDate() + 1);
  }
  return days;
}

export function burndown(findings: Finding[], from: string, to: string): BurndownPoint[] {
  return eachDay(from, to).map((date) => ({
    date,
    remaining: findings.filter((finding) => isResidual(statusAsOf(finding, `${date}T23:59:59.999Z`))).length,
  }));
}
