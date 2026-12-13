import {
  CVSS40_BASE,
  CVSS40_ORDER,
  CVSS40_VALUE_SET,
  emptyCvss40,
  type Cvss40Metric,
  type Cvss40Vector,
} from "./metrics";

export interface ParseOk40 {
  ok: true;
  vector: Cvss40Vector;
  notes: string[];
}

export interface ParseErr40 {
  ok: false;
  error: string;
}

const METRIC_SET = new Set<string>(CVSS40_ORDER);

function canonicalize(metric: Cvss40Metric, rawValue: string): string | null {
  const allowed = CVSS40_VALUE_SET[metric];
  const found = allowed.find((value) => value.toUpperCase() === rawValue.toUpperCase());
  return found ?? null;
}

export function serializeCvss40(vector: Cvss40Vector): string {
  const parts: string[] = [];
  for (const metric of CVSS40_ORDER) {
    const value = vector[metric];
    if (!value || value === "X") continue;
    parts.push(`${metric}:${value}`);
  }
  return `CVSS:4.0/${parts.join("/")}`;
}

export function parseCvss40(input: string): ParseOk40 | ParseErr40 {
  if (typeof input !== "string") return { ok: false, error: "Vector must be text." };
  const notes: string[] = [];
  let raw = input.trim();
  if (raw !== input) notes.push("Surrounding whitespace was removed.");
  if (/\s/.test(raw)) {
    raw = raw.replace(/\s+/g, "");
    notes.push("Internal whitespace was removed.");
  }
  if (!/^cvss:/i.test(raw)) {
    return { ok: false, error: "Missing CVSS prefix. Expected a vector starting with CVSS:4.0/." };
  }
  const slash = raw.indexOf("/");
  const head = (slash === -1 ? raw : raw.slice(0, slash)).toUpperCase();
  const versionToken = head.slice("CVSS:".length);
  if (versionToken !== "4.0") {
    if (versionToken === "3.1" || versionToken === "3.0") {
      return { ok: false, error: `Unknown version for this calculator: ${versionToken}. That is a CVSS 3.1 vector.` };
    }
    return {
      ok: false,
      error: versionToken
        ? `Unknown CVSS version "${versionToken}". This calculator accepts 4.0.`
        : "Missing CVSS version. Expected CVSS:4.0/.",
    };
  }
  if (slash === -1) return { ok: false, error: "Vector has no metrics after the version prefix." };
  const body = raw.slice(slash + 1);
  const segments = body.split("/");
  const vector = emptyCvss40();
  const seen = new Set<string>();
  let caseChanged = head !== raw.slice(0, slash).toUpperCase() ? false : raw.slice(0, "CVSS:".length) !== "CVSS";
  if (raw.slice(0, 5).toUpperCase() === "CVSS" && raw.slice(0, 5) !== "CVSS") caseChanged = true;
  for (const segment of segments) {
    if (segment === "") return { ok: false, error: "Vector contains an empty segment." };
    const colon = segment.indexOf(":");
    if (colon <= 0 || colon === segment.length - 1) {
      return { ok: false, error: `Invalid metric segment "${segment}". Expected METRIC:VALUE.` };
    }
    const metricRaw = segment.slice(0, colon);
    const valueRaw = segment.slice(colon + 1);
    const metric = metricRaw.toUpperCase();
    if (metric !== metricRaw) caseChanged = true;
    if (!METRIC_SET.has(metric)) return { ok: false, error: `Unknown metric "${metricRaw}".` };
    const key = metric as Cvss40Metric;
    const canonical = canonicalize(key, valueRaw);
    if (!canonical) {
      const allowed = CVSS40_VALUE_SET[key];
      return { ok: false, error: `Invalid value "${valueRaw}" for ${metric}. Expected ${allowed.join(", ")}.` };
    }
    if (canonical !== valueRaw) caseChanged = true;
    if (seen.has(metric)) return { ok: false, error: `Duplicate metric "${metric}".` };
    seen.add(metric);
    vector[key] = canonical;
  }
  if (caseChanged) notes.push("Letter case was normalized.");
  const missing = CVSS40_BASE.filter((metric) => !seen.has(metric));
  if (missing.length > 0) return { ok: false, error: `Missing base metric(s): ${missing.join(", ")}.` };
  return { ok: true, vector, notes };
}
