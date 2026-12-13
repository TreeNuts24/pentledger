import { describe, expect, it } from "vitest";
import { SEED_FINDINGS } from "../data/findings";
import { ENGAGEMENT } from "../data/engagement";
import { scoreDistribution } from "./charts-data";
import {
  emptyCvss31,
  explainCvss31,
  hasEnvironmental,
  hasTemporal,
  parseCvss31,
  privilegeWeight,
  scoreCvss31,
} from "./cvss31";
import { emptyCvss40, explainCvss40, parseCvss40, scoreCvss40 } from "./cvss40";
import { deriveScore, overallRisk, retestDiff } from "./findings";
import { filterFindings, sortFindings, type ScoredFinding } from "./filters";
import { validateImport } from "./import-schema";
import { renderMarkdown } from "./markdown-safe";
import { parseFilterQuery, slugSeverity, slugStatus, vectorFromLocation } from "./permalink";
import { findingsToCsv } from "./report-csv";
import { buildReportDocument } from "./report-json";
import { severityRank } from "./severity";
import { defaultFilters, loadBundle, saveBundle, type KeyValueStore } from "./storage";
import { allowedTransitions, applyTransition, transitionReason } from "./workflow";

const sample = SEED_FINDINGS[0];
if (!sample) throw new Error("seed missing");

function scored(finding = sample): ScoredFinding {
  return { ...finding, score: 9.8, severity: "Critical", baseScore: 9.8 };
}

describe("coverage gaps", () => {
  it("explains incomplete and complete vectors", () => {
    expect(explainCvss31(emptyCvss31())).toMatch(/Set every base/);
    const parsed = parseCvss31("cvss:3.1/av:a/ac:l/pr:h/ui:r/s:u/c:n/i:l/a:h");
    if (!parsed.ok) throw new Error(parsed.error);
    expect(explainCvss31(parsed.vector)).toMatch(/adjacent/);
    expect(hasTemporal(parsed.vector)).toBe(false);
    expect(hasEnvironmental(parsed.vector)).toBe(false);
    expect(privilegeWeight("Z", false)).toBeNaN();
    expect(explainCvss40(emptyCvss40())).toMatch(/Set every base/);
    const v4 = parseCvss40("CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N");
    if (!v4.ok) throw new Error(v4.error);
    expect(explainCvss40(v4.vector)).toMatch(/closer access/);
    expect(scoreCvss40(v4.vector)?.score).toBeGreaterThanOrEqual(0);
  });

  it("rejects messy 3.1 and 4.0 vectors", () => {
    expect(parseCvss31("  CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").ok).toBe(true);
    expect(parseCvss31("not a vector").ok).toBe(false);
    expect(parseCvss31("CVSS:").ok).toBe(false);
    expect(parseCvss31("CVSS:4.0/AV:N").ok).toBe(false);
    expect(parseCvss31("CVSS:2.0/AV:N").ok).toBe(false);
    expect(parseCvss31("CVSS:3.1/").ok).toBe(false);
    expect(parseCvss31("CVSS:3.1/AV:N//AC:L").ok).toBe(false);
    expect(parseCvss31("CVSS:3.1/NOPE:N").ok).toBe(false);
    expect(parseCvss31("CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").ok).toBe(false);
    expect(parseCvss31("CVSS:3.1/AV:N/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").ok).toBe(false);
    expect(parseCvss31("   CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N").ok).toBe(true);
    const spaced = parseCvss31("CVSS:3.1/AV:N AC:L");
    expect(spaced.ok).toBe(false);
    expect(deriveScore("nope").vectorError).toBeTruthy();
    expect(parseCvss40("CVSS:4.0/AV:N//AC:L").ok).toBe(false);
    expect(parseCvss40("nope").ok).toBe(false);
    expect(parseCvss40("CVSS:3.1/AV:N").ok).toBe(false);
    const bad = parseCvss40("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:Z");
    expect(bad.ok).toBe(false);
  });

  it("sorts, filters, and labels", () => {
    const rows = SEED_FINDINGS.map((finding, index) => ({ ...scored(finding), score: index === 12 ? null : 5 }));
    for (const key of ["id", "title", "severity", "score", "cwe", "owasp", "asset", "status"] as const) {
      expect(sortFindings(rows, key, "asc").length).toBe(rows.length);
      expect(sortFindings(rows, key, "desc").length).toBe(rows.length);
    }
    expect(
      filterFindings(rows, {
        ...defaultFilters(),
        owasp: ["not-a-category"],
        assets: [],
        severities: [],
        statuses: [],
        has40: false,
        q: "",
      }),
    ).toEqual([]);
    expect(filterFindings(rows, { ...defaultFilters(), assets: ["missing.example"] })).toEqual([]);
    expect(slugSeverity("In progress")).toBe("in-progress");
    expect(slugStatus("Open")).toBe("open");
    expect(slugStatus("In progress")).toBe("in-progress");
    expect(severityRank("Low")).toBeGreaterThan(severityRank("High"));
    expect(
      scoreDistribution([{ score: null }, { score: 10 }, { score: 0 }]).find((bin) => bin.label === "10")?.count,
    ).toBe(1);
  });

  it("renders markdown structure and skips unsafe links", () => {
    const html = renderMarkdown(
      "# Title\n\n- one\n- *two*\n\n```\ncode\n```\n\nSee [x](javascript:alert(1)) and [y](https://example.com).",
    );
    expect(html).toContain("<h1>");
    expect(html).toContain("<ul>");
    expect(html).toContain("<pre>");
    expect(html).not.toContain("javascript:");
    expect(html).toContain("https://example.com");
    expect(renderMarkdown("```only```")).toContain("<pre>");
  });

  it("covers permalink and storage edges", () => {
    expect(vectorFromLocation("", "#CVSS:3.1/AV:N").source).toBe("hash");
    expect(vectorFromLocation("?vector=%25", "").raw).toBe("%");
    const parsed = parseFilterQuery("?cvss40=nope&severity=nope");
    expect(parsed.ignored.length).toBeGreaterThan(0);
    const memory = new Map<string, string>();
    const store: KeyValueStore = {
      getItem: (key) => memory.get(key) ?? null,
      setItem: (key, value) => memory.set(key, value),
      removeItem: (key) => memory.delete(key),
    };
    expect(loadBundle(store).bundle).toBeNull();
    memory.set(
      "pentledger.v1",
      JSON.stringify({ schemaVersion: 1, document: { nope: true }, theme: "dark", view: "technical" }),
    );
    expect(loadBundle(store).notice).toMatch(/unreadable/);
    const throwing: KeyValueStore = {
      getItem: () => null,
      setItem: () => {
        throw new Error("nope");
      },
      removeItem: () => {
        throw new Error("nope");
      },
    };
    const document = buildReportDocument(ENGAGEMENT, [sample], "2026-12-13T00:00:00.000Z");
    expect(
      saveBundle(throwing, {
        schemaVersion: 1,
        document,
        theme: "light",
        view: "executive",
        filters: defaultFilters(),
      }),
    ).toMatch(/unavailable/);
    expect(loadBundle(null).unavailable).toBe(true);
  });

  it("covers workflow and import rejections", () => {
    expect(allowedTransitions("Open")).toContain("In progress");
    expect(transitionReason("Open", "Open")).toMatch(/already/);
    const open = { ...sample, status: "Open" as const };
    expect(applyTransition(open, { to: "Accepted risk", at: "not-a-date" }).ok).toBe(false);
    expect(applyTransition(open, { to: "Accepted risk", at: "2026-12-13T00:00:00.000Z", justification: "ok" }).ok).toBe(
      false,
    );
    const accepted = applyTransition(open, {
      to: "Accepted risk",
      at: "2026-12-13T00:00:00.000Z",
      justification: "Cost exceeds the exposure this quarter.",
      reviewDate: "2027-03-01",
    });
    if (!accepted.ok) throw new Error(accepted.error);
    const reopened = applyTransition(accepted.finding, { to: "Open", at: "2026-12-14T00:00:00.000Z" });
    if (!reopened.ok) throw new Error(reopened.error);
    expect(reopened.finding.acceptedJustification).toBeNull();
    expect(retestDiff({ ...sample, statusHistory: [] }, deriveScore(sample.vector31))).toBeNull();
    expect(retestDiff({ ...sample, status: "Fixed" }, deriveScore(sample.vector31))).toMatch(/Original/);
    expect(retestDiff({ ...sample, status: "Fixed", vector31: null }, deriveScore(null))).toMatch(/Informational/);
    expect(overallRisk([]).rating).toBe("None");
    const csv = findingsToCsv([scored()]);
    expect(csv).toContain(sample.id);
    const badVector = structuredClone(sample);
    badVector.vector40 = "CVSS:4.0/NOPE";
    badVector.status = "Accepted risk";
    badVector.acceptedJustification = null;
    badVector.targetDate = "2020-01-01";
    const text = JSON.stringify(
      buildReportDocument(ENGAGEMENT, [badVector, structuredClone(badVector)], "2026-12-13T00:00:00.000Z"),
    );
    const result = validateImport(text);
    expect(result.ok).toBe(false);
    expect(validateImport("[]").ok).toBe(false);
    expect(scoreCvss31(emptyCvss31())).toBeNull();
  });
});
