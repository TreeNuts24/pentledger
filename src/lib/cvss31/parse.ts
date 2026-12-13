import {
  BASE_METRICS,
  CVSS31_ORDER,
  CVSS31_VALUE_SET,
  type Cvss31Metric,
  type Cvss31Vector,
  emptyCvss31,
} from "./metrics";

export interface ParseOk {
  ok: true;
  vector: Cvss31Vector;
  notes: string[];
  version: "3.0" | "3.1";
}

export interface ParseErr {
  ok: false;
  error: string;
}

export type ParseResult = ParseOk | ParseErr;

const METRIC_SET = new Set<string>(CVSS31_ORDER);

export function serializeCvss31(vector: Cvss31Vector, version: "3.0" | "3.1" = "3.1"): string {
  const parts: string[] = [];
  for (const metric of CVSS31_ORDER) {
    const value = vector[metric];
    if (!value || value === "X") continue;
    parts.push(`${metric}:${value}`);
  }
  return `CVSS:${version}/${parts.join("/")}`;
}

export function parseCvss31(input: string): ParseResult {
  if (typeof input !== "string") return { ok: false, error: "Vector must be text." };
  const notes: string[] = [];
  let raw = input;
  const trimmed = raw.trim();
  if (trimmed !== raw) {
    notes.push("Surrounding whitespace was removed.");
    raw = trimmed;
  }
  if (/\s/.test(raw)) {
    const collapsed = raw.replace(/\s+/g, "");
    if (!collapsed.includes(":") || collapsed.length < 8) {
      return { ok: false, error: "Vector contains whitespace that cannot be normalized." };
    }
    notes.push("Internal whitespace was removed.");
    raw = collapsed;
  }
  if (/[a-z]/.test(raw)) {
    raw = raw.toUpperCase();
    notes.push("Letter case was normalized.");
  }
  if (!raw.startsWith("CVSS:")) {
    return { ok: false, error: "Missing CVSS prefix. Expected a vector starting with CVSS:3.1/." };
  }
  const slash = raw.indexOf("/");
  const head = slash === -1 ? raw : raw.slice(0, slash);
  const versionToken = head.slice("CVSS:".length);
  if (versionToken !== "3.1" && versionToken !== "3.0") {
    if (versionToken === "4.0") {
      return { ok: false, error: "Unknown version for this calculator: 4.0. That is a CVSS 4.0 vector." };
    }
    return {
      ok: false,
      error: versionToken
        ? `Unknown CVSS version "${versionToken}". This calculator accepts 3.0 and 3.1.`
        : "Missing CVSS version. Expected CVSS:3.1/.",
    };
  }
  if (versionToken === "3.0") notes.push("Scored with 3.1 formulas.");
  if (slash === -1 || slash === raw.length - 1) {
    return { ok: false, error: "Vector has no metrics after the version prefix." };
  }
  const body = raw.slice(slash + 1);
  const segments = body.split("/");
  const vector = emptyCvss31();
  const seen = new Set<string>();
  for (const segment of segments) {
    if (segment === "") return { ok: false, error: "Vector contains an empty segment." };
    const colon = segment.indexOf(":");
    if (colon <= 0 || colon === segment.length - 1 || segment.indexOf(":", colon + 1) !== -1) {
      return { ok: false, error: `Invalid metric segment "${segment}". Expected METRIC:VALUE.` };
    }
    const metric = segment.slice(0, colon);
    const value = segment.slice(colon + 1);
    if (!METRIC_SET.has(metric)) {
      return { ok: false, error: `Unknown metric "${metric}".` };
    }
    const key = metric as Cvss31Metric;
    const allowed = CVSS31_VALUE_SET[key];
    if (!allowed.includes(value)) {
      return { ok: false, error: `Invalid value "${value}" for ${metric}. Expected ${allowed.join(", ")}.` };
    }
    if (seen.has(metric)) return { ok: false, error: `Duplicate metric "${metric}".` };
    seen.add(metric);
    vector[key] = value;
  }
  const missing = BASE_METRICS.filter((metric) => !seen.has(metric));
  if (missing.length > 0) {
    return { ok: false, error: `Missing base metric(s): ${missing.join(", ")}.` };
  }
  return { ok: true, vector, notes, version: versionToken };
}
