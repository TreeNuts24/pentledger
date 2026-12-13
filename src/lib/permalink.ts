export interface LocatedVector {
  raw: string | null;
  source: "query" | "hash" | null;
}

/** Accept encoded or raw CVSS text from a query value or a FIRST-style hash. */
export function normalizeVectorParam(raw: string): string {
  let value = raw.trim();
  if (value.startsWith("#")) value = value.slice(1);
  for (let i = 0; i < 2; i += 1) {
    if (!/%[0-9A-Fa-f]{2}/.test(value)) break;
    try {
      const decoded = decodeURIComponent(value);
      if (decoded === value) break;
      value = decoded;
    } catch {
      break;
    }
  }
  return value.replace(/\s+/g, "");
}

export function vectorFromLocation(search: string, hash: string): LocatedVector {
  const params = new URLSearchParams(search.startsWith("?") ? search.slice(1) : search);
  const query = params.get("vector");
  if (query && query.trim()) return { raw: normalizeVectorParam(query), source: "query" };
  if (hash && hash.length > 1) {
    const body = hash.startsWith("#") ? hash.slice(1) : hash;
    if (/^cvss:/i.test(decodeSafe(body))) return { raw: normalizeVectorParam(body), source: "hash" };
  }
  return { raw: null, source: null };
}

function decodeSafe(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

export function vectorToQuery(vector: string): string {
  return encodeURIComponent(vector);
}

export interface FilterQuery {
  severities: string[];
  statuses: string[];
  owasp: string[];
  assets: string[];
  has40: boolean;
  q: string;
}

const SEVERITY_SLUGS = ["critical", "high", "medium", "low", "info", "none"] as const;
const STATUS_SLUGS = ["open", "in-progress", "fixed", "retest", "accepted-risk"] as const;

export const SEVERITY_FROM_SLUG: Record<(typeof SEVERITY_SLUGS)[number], string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
  none: "None",
};

export const STATUS_FROM_SLUG: Record<(typeof STATUS_SLUGS)[number], string> = {
  open: "Open",
  "in-progress": "In progress",
  fixed: "Fixed",
  retest: "Retest",
  "accepted-risk": "Accepted risk",
};

export function slugSeverity(label: string): string {
  return label.toLowerCase().replace(/\s+/g, "-");
}

export function slugStatus(label: string): string {
  if (label === "In progress") return "in-progress";
  if (label === "Accepted risk") return "accepted-risk";
  return label.toLowerCase();
}

export function parseFilterQuery(search: string): { filters: FilterQuery; ignored: string[] } {
  const params = new URLSearchParams(search.startsWith("?") ? search.slice(1) : search);
  const ignored: string[] = [];
  const take = (key: string, allowed: readonly string[]) => {
    const raw = params.get(key);
    if (!raw) return [] as string[];
    const out: string[] = [];
    for (const part of raw
      .split(",")
      .map((item) => item.trim())
      .filter(Boolean)) {
      const slug = part.toLowerCase();
      if ((allowed as readonly string[]).includes(slug)) out.push(slug);
      else ignored.push(`${key}=${part}`);
    }
    return out;
  };
  const severities = take("severity", SEVERITY_SLUGS);
  const statuses = take("status", STATUS_SLUGS);
  const owasp = (params.get("owasp") ?? "")
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
  const assets = (params.get("asset") ?? "")
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
  const flag = params.get("cvss40");
  let has40 = false;
  if (flag !== null && flag !== "") {
    if (flag === "1" || flag === "true") has40 = true;
    else ignored.push(`cvss40=${flag}`);
  }
  return {
    filters: { severities, statuses, owasp, assets, has40, q: params.get("q") ?? "" },
    ignored,
  };
}

export function serializeFilterQuery(filters: FilterQuery): string {
  const params = new URLSearchParams();
  if (filters.severities.length) params.set("severity", filters.severities.join(","));
  if (filters.statuses.length) params.set("status", filters.statuses.join(","));
  if (filters.owasp.length) params.set("owasp", filters.owasp.join(","));
  if (filters.assets.length) params.set("asset", filters.assets.join(","));
  if (filters.has40) params.set("cvss40", "1");
  if (filters.q.trim()) params.set("q", filters.q);
  const text = params.toString();
  return text ? `?${text}` : "";
}
