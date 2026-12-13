import { z } from "zod";
import { parseCvss31 } from "./cvss31";
import { parseCvss40 } from "./cvss40";
import { APP_VERSION, STATUSES, type Finding } from "./types";
import type { Engagement } from "./types";

export const MAX_IMPORT_BYTES = 1_000_000;
const MAX_STRING = 20_000;

const shortText = z.string().min(1).max(MAX_STRING);
const optionalText = z.string().max(MAX_STRING);
const day = z.string().regex(/^\d{4}-\d{2}-\d{2}$/, "Expected YYYY-MM-DD");
const scale = z.union([z.literal(1), z.literal(2), z.literal(3), z.literal(4), z.literal(5)]);

const findingSchema = z.object({
  id: z.string().regex(/^F-\d+$/, "Finding id must look like F-01"),
  title: shortText,
  vector31: z.string().max(400).nullable(),
  vector40: z.string().max(500).nullable(),
  assets: z.array(shortText).min(1).max(12),
  cwe: z.string().regex(/^CWE-\d+$/, "CWE must look like CWE-89"),
  cweName: shortText,
  owasp2021: shortText,
  owasp2021Url: z.string().url(),
  owasp2025: shortText,
  owasp2025Url: z.string().url(),
  wstg: shortText,
  wstgUrl: z.string().url(),
  summary: shortText,
  businessImpact: shortText,
  technical: shortText,
  reproduction: shortText,
  evidence: z
    .array(
      z.object({
        title: shortText,
        lines: z.array(z.string().max(MAX_STRING)).max(40),
      }),
    )
    .max(6),
  likelihood: scale,
  impact: scale,
  remediationShort: shortText,
  remediationLong: shortText,
  references: z.array(z.object({ label: shortText, href: z.string().url() })).max(12),
  discovered: day,
  status: z.enum(STATUSES),
  ownerRole: shortText,
  targetDate: day.nullable(),
  statusHistory: z
    .array(
      z.object({
        at: z.string().refine((value) => !Number.isNaN(Date.parse(value)), "Invalid timestamp"),
        from: z.enum(STATUSES).nullable(),
        to: z.enum(STATUSES),
        note: optionalText,
      }),
    )
    .min(1)
    .max(40),
  retestNotes: optionalText,
  acceptedJustification: optionalText.nullable(),
  acceptedReviewDate: day.nullable(),
  source: z.enum(["seed", "user"]),
});

const engagementSchema = z.object({
  client: shortText,
  testerFirm: shortText,
  tester: shortText,
  targetName: shortText,
  assessmentType: shortText,
  windowStart: day,
  windowEnd: day,
  reportVersion: shortText,
  confidentiality: shortText,
});

export const reportSchema = z.object({
  schemaVersion: z.literal(1),
  generatedAt: z.string().refine((value) => !Number.isNaN(Date.parse(value)), "Invalid generatedAt"),
  tool: z.object({ name: z.literal("Pentledger"), version: z.string().min(1).max(32) }),
  cvss: z.object({ primary: z.literal("3.1"), secondary: z.literal("4.0") }),
  engagement: engagementSchema,
  findings: z.array(findingSchema).min(1).max(200),
});

export type ReportDocument = z.infer<typeof reportSchema>;

function forbiddenKey(value: unknown, path = "root"): string | null {
  if (!value || typeof value !== "object") return null;
  if (Array.isArray(value)) {
    for (let index = 0; index < value.length; index += 1) {
      const hit = forbiddenKey(value[index], `${path}[${index}]`);
      if (hit) return hit;
    }
    return null;
  }
  for (const key of Object.keys(value)) {
    if (key === "__proto__" || key === "constructor" || key === "prototype") {
      return `Forbidden key "${key}" at ${path}.`;
    }
    const hit = forbiddenKey((value as Record<string, unknown>)[key], `${path}.${key}`);
    if (hit) return hit;
  }
  return null;
}

function httpUrlError(value: string, path: string): string | null {
  let protocol = "";
  try {
    protocol = new URL(value).protocol;
  } catch {
    protocol = "";
  }
  if (protocol === "http:" || protocol === "https:") return null;
  return `${path}: must be an http(s) URL (${value}).`;
}

function vectorErrors(findings: Finding[]): string[] {
  const errors: string[] = [];
  findings.forEach((finding, index) => {
    if (finding.vector31) {
      const parsed = parseCvss31(finding.vector31);
      if (!parsed.ok) errors.push(`findings[${index}].vector31: ${parsed.error}`);
    }
    if (finding.vector40) {
      const parsed = parseCvss40(finding.vector40);
      if (!parsed.ok) errors.push(`findings[${index}].vector40: ${parsed.error}`);
    }
    if (finding.status === "Accepted risk" && !finding.acceptedJustification) {
      errors.push(`findings[${index}] is Accepted risk without a justification.`);
    }
    if (finding.targetDate && finding.targetDate < finding.discovered) {
      errors.push(`findings[${index}] target date is before the discovered date.`);
    }
    const links: Array<[string, string]> = [
      ["owasp2021Url", finding.owasp2021Url],
      ["owasp2025Url", finding.owasp2025Url],
      ["wstgUrl", finding.wstgUrl],
    ];
    for (const [field, value] of links) {
      const problem = httpUrlError(value, `findings[${index}].${field}`);
      if (problem) errors.push(problem);
    }
    finding.references.forEach((ref, refIndex) => {
      const problem = httpUrlError(ref.href, `findings[${index}].references[${refIndex}].href`);
      if (problem) errors.push(problem);
    });
  });
  const ids = new Set<string>();
  for (const finding of findings) {
    if (ids.has(finding.id)) errors.push(`Duplicate finding id ${finding.id}.`);
    ids.add(finding.id);
  }
  return errors;
}

function migrate(value: unknown): { value: unknown; warning: string | null; error: string | null } {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return { value, warning: null, error: null };
  }
  const record = value as Record<string, unknown>;
  if (record.schemaVersion === 1 || record.schemaVersion === undefined) return { value, warning: null, error: null };
  if (record.schemaVersion === 0 && Array.isArray(record.findings)) {
    return {
      value: {
        ...record,
        schemaVersion: 1,
        tool: record.tool ?? { name: "Pentledger", version: APP_VERSION },
        cvss: record.cvss ?? { primary: "3.1", secondary: "4.0" },
      },
      warning: "Imported schemaVersion 0 was migrated to schemaVersion 1.",
      error: null,
    };
  }
  return {
    value,
    warning: null,
    error: `Unsupported schemaVersion ${String(record.schemaVersion)}. This build accepts version 1 (and migrates version 0).`,
  };
}

export interface ImportSuccess {
  ok: true;
  document: ReportDocument;
  warnings: string[];
}

export interface ImportFailure {
  ok: false;
  errors: string[];
}

export function validateImport(text: string, byteLength = text.length): ImportSuccess | ImportFailure {
  if (byteLength > MAX_IMPORT_BYTES) {
    return { ok: false, errors: [`File is larger than ${MAX_IMPORT_BYTES} bytes.`] };
  }
  if (!text.trim()) return { ok: false, errors: ["The file is empty."] };
  let raw: unknown;
  try {
    raw = JSON.parse(text, (key, value: unknown) => {
      if (key === "__proto__" || key === "constructor" || key === "prototype") {
        throw new Error(`Forbidden key "${key}".`);
      }
      return value;
    }) as unknown;
  } catch (error) {
    const message = error instanceof Error ? error.message : "The file is not valid JSON.";
    if (message.startsWith("Forbidden key")) return { ok: false, errors: [message] };
    return { ok: false, errors: ["The file is not valid JSON."] };
  }
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return { ok: false, errors: ["The file must be a JSON object."] };
  }
  const polluted = forbiddenKey(raw);
  if (polluted) return { ok: false, errors: [polluted] };
  const migrated = migrate(raw);
  if (migrated.error) return { ok: false, errors: [migrated.error] };
  const parsed = reportSchema.safeParse(migrated.value);
  if (!parsed.success) {
    const errors = parsed.error.issues.slice(0, 20).map((issue) => {
      const path = issue.path.length ? issue.path.join(".") : "document";
      return `${path}: ${issue.message}`;
    });
    return { ok: false, errors };
  }
  const vectors = vectorErrors(parsed.data.findings);
  if (vectors.length) return { ok: false, errors: vectors };
  const warnings = migrated.warning ? [migrated.warning] : [];
  return { ok: true, document: parsed.data, warnings };
}

export function emptyEngagement(): Engagement {
  return {
    client: "Halcyon Freight Co.",
    testerFirm: "Pentledger Lab",
    tester: "Zigh Ghaykub",
    targetName: "ShipTrack Customer Portal",
    assessmentType: "Grey-box web application & API penetration test",
    windowStart: "2026-11-02",
    windowEnd: "2026-11-13",
    reportVersion: "1.1",
    confidentiality: "FICTIONAL – PORTFOLIO DEMONSTRATION",
  };
}
