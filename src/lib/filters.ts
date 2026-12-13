import type { Severity } from "./severity";
import type { Finding, FindingStatus } from "./types";
import type { FilterQuery } from "./permalink";
import { SEVERITY_FROM_SLUG, STATUS_FROM_SLUG } from "./permalink";

export interface ScoredFinding extends Finding {
  score: number | null;
  severity: Severity;
  baseScore: number | null;
}

export interface HighlightPart {
  text: string;
  match: boolean;
}

export function highlight(text: string, query: string): HighlightPart[] {
  const q = query.trim();
  if (!q) return [{ text, match: false }];
  const lower = text.toLowerCase();
  const needle = q.toLowerCase();
  const parts: HighlightPart[] = [];
  let cursor = 0;
  while (cursor < text.length) {
    const index = lower.indexOf(needle, cursor);
    if (index === -1) {
      parts.push({ text: text.slice(cursor), match: false });
      break;
    }
    if (index > cursor) parts.push({ text: text.slice(cursor, index), match: false });
    parts.push({ text: text.slice(index, index + needle.length), match: true });
    cursor = index + needle.length;
  }
  return parts.filter((part) => part.text.length > 0);
}

function haystack(finding: Finding): string {
  return [
    finding.id,
    finding.title,
    finding.summary,
    finding.businessImpact,
    finding.technical,
    finding.reproduction,
    finding.remediationShort,
    finding.remediationLong,
    finding.cwe,
    finding.cweName,
    finding.owasp2021,
    finding.owasp2025,
  ]
    .join("\n")
    .toLowerCase();
}

export function matchesFilters(finding: ScoredFinding, filters: FilterQuery): boolean {
  if (filters.severities.length) {
    const allowed = new Set(
      filters.severities.map((slug) => SEVERITY_FROM_SLUG[slug as keyof typeof SEVERITY_FROM_SLUG]),
    );
    if (!allowed.has(finding.severity)) return false;
  }
  if (filters.statuses.length) {
    const allowed = new Set(
      filters.statuses.map((slug) => STATUS_FROM_SLUG[slug as keyof typeof STATUS_FROM_SLUG] as FindingStatus),
    );
    if (!allowed.has(finding.status)) return false;
  }
  if (filters.owasp.length) {
    const blob = `${finding.owasp2021} ${finding.owasp2025}`.toLowerCase();
    if (!filters.owasp.some((item) => blob.includes(item.toLowerCase()))) return false;
  }
  if (filters.assets.length) {
    if (!finding.assets.some((asset) => filters.assets.includes(asset))) return false;
  }
  if (filters.has40 && !finding.vector40) return false;
  const q = filters.q.trim().toLowerCase();
  if (q && !haystack(finding).includes(q)) return false;
  return true;
}

export function filterFindings(findings: ScoredFinding[], filters: FilterQuery): ScoredFinding[] {
  return findings.filter((finding) => matchesFilters(finding, filters));
}

const SEVERITY_SORT = ["Critical", "High", "Medium", "Low", "Info", "None"];

export function sortFindings(
  findings: ScoredFinding[],
  key: "id" | "title" | "severity" | "score" | "cwe" | "owasp" | "asset" | "status",
  direction: "asc" | "desc",
): ScoredFinding[] {
  const sign = direction === "asc" ? 1 : -1;
  const copy = [...findings];
  copy.sort((a, b) => {
    let cmp = 0;
    if (key === "score") {
      const as = a.score === null ? Number.NEGATIVE_INFINITY : a.score;
      const bs = b.score === null ? Number.NEGATIVE_INFINITY : b.score;
      cmp = as - bs;
    } else if (key === "severity") {
      cmp = SEVERITY_SORT.indexOf(b.severity) - SEVERITY_SORT.indexOf(a.severity);
    } else if (key === "asset") {
      cmp = (a.assets[0] ?? "").localeCompare(b.assets[0] ?? "");
    } else if (key === "owasp") {
      cmp = a.owasp2021.localeCompare(b.owasp2021);
    } else if (key === "id") cmp = a.id.localeCompare(b.id, undefined, { numeric: true });
    else if (key === "title") cmp = a.title.localeCompare(b.title);
    else if (key === "cwe") cmp = a.cwe.localeCompare(b.cwe, undefined, { numeric: true });
    else cmp = a.status.localeCompare(b.status);
    return cmp * sign;
  });
  return copy;
}
