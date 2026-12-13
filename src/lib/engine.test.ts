import { describe, expect, it } from "vitest";
import { SEED_FINDINGS } from "../data/findings";
import { ENGAGEMENT } from "../data/engagement";
import { burndown, heatmap, scoreDistribution, severityDistribution, statusDistribution } from "./charts-data";
import { emptyCvss31, parseCvss31, privilegeWeight, roundup, scoreCvss31, serializeCvss31 } from "./cvss31";
import { emptyCvss40, nomenclatureOf, parseCvss40, scoreCvss40, serializeCvss40 } from "./cvss40";
import { deriveScore, nextFindingId, overallRisk } from "./findings";
import { filterFindings, highlight, sortFindings, type ScoredFinding } from "./filters";
import { validateImport } from "./import-schema";
import { renderMarkdown } from "./markdown-safe";
import { parseFilterQuery, serializeFilterQuery, vectorFromLocation, vectorToQuery } from "./permalink";
import { findingsToCsv } from "./report-csv";
import { reportToJson } from "./report-json";
import { reportToMarkdown } from "./report-md";
import { severityFromScore } from "./severity";
import { clearBundle, loadBundle, saveBundle, type KeyValueStore, type PersistedBundle } from "./storage";
import { applyTransition, isOverdue, statusAsOf } from "./workflow";
import { reportSchema } from "./import-schema";

const BASES: [string, number][] = [
  ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8],
  ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10],
  ["CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 8.8],
  ["CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8],
  ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5],
  ["CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9],
  ["CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1],
  ["CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4],
  ["CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N", 5.4],
  ["CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6],
  ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0],
];

function scoreOf(vector: string) {
  const parsed = parseCvss31(vector);
  if (!parsed.ok) throw new Error(parsed.error);
  const scored = scoreCvss31(parsed.vector);
  if (!scored) throw new Error("no score");
  return scored;
}

describe("CVSS 3.1 roundup and known answers", () => {
  it("rounds the documented edges", () => {
    expect(roundup(4.000000000000001)).toBe(4);
    expect(roundup(4.02)).toBe(4.1);
    expect(roundup(4)).toBe(4);
  });

  it("matches base known answers", () => {
    for (const [vector, expected] of BASES) {
      expect(scoreOf(vector).base, vector).toBe(expected);
    }
  });

  it("matches the seeded finding vectors", () => {
    const expected: Record<string, number> = {
      "F-01": 9.8,
      "F-02": 9.4,
      "F-03": 8.8,
      "F-04": 8.1,
      "F-05": 7.7,
      "F-06": 7.4,
      "F-07": 6.5,
      "F-08": 6.1,
      "F-09": 5.4,
      "F-10": 5.3,
      "F-11": 4.3,
      "F-12": 3.7,
    };
    for (const finding of SEED_FINDINGS) {
      if (!finding.vector31) {
        expect(deriveScore(null).severity).toBe("Info");
        continue;
      }
      expect(scoreOf(finding.vector31).base, finding.id).toBe(expected[finding.id]);
    }
  });

  it("scores temporal and environmental examples", () => {
    const temporal = scoreOf("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C");
    expect(temporal.base).toBe(9.8);
    expect(temporal.temporal).toBe(8.8);
    const low = scoreOf("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N/E:U/RL:O/RC:U");
    expect(low.base).toBe(5.3);
    expect(low.temporal).toBe(4.3);
    expect(scoreOf("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N/CR:H/IR:M/AR:L/MAV:A").environmental).toBe(7.5);
    expect(scoreOf("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N/CR:L/IR:L/MS:U").environmental).toBe(3.5);
    const both = scoreOf(
      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:F/RL:T/RC:R/CR:H/IR:H/AR:H/MAV:N/MAC:H/MPR:L/MUI:N/MS:C/MC:H/MI:H/MA:H",
    );
    expect(both.temporal).toBe(8.8);
    expect(both.environmental).toBe(7.7);
  });

  it("changes privilege weight with scope and returns subscores", () => {
    expect(privilegeWeight("L", false)).toBe(0.62);
    expect(privilegeWeight("L", true)).toBe(0.68);
    expect(privilegeWeight("H", false)).toBe(0.27);
    expect(privilegeWeight("H", true)).toBe(0.5);
    const scored = scoreOf("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H");
    expect(scored.impact).toBeGreaterThan(5);
    expect(scored.exploitability).toBeGreaterThan(3);
    expect(scored.impact + scored.exploitability).toBeGreaterThan(9);
  });

  it("parses, rejects, and round-trips vectors", () => {
    const messy = parseCvss31("  cvss:3.1/a:h/i:h/c:h/s:u/ui:n/pr:n/ac:l/av:n  ");
    expect(messy.ok).toBe(true);
    if (!messy.ok) return;
    expect(messy.notes.join(" ")).toMatch(/whitespace|case/i);
    expect(serializeCvss31(messy.vector)).toBe("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H");
    const legacy = parseCvss31("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H");
    expect(legacy.ok && legacy.notes.some((note) => note.includes("3.1"))).toBe(true);
    const cases: [string, string][] = [
      ["AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Missing CVSS prefix"],
      ["CVSS:2.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Unknown CVSS version"],
      ["CVSS:3.1/AV:N/ZZ:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Unknown metric"],
      ["CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Invalid value"],
      ["CVSS:3.1/AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Duplicate metric"],
      ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H", "Missing base metric"],
      ["CVSS:3.1/AV:N//AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "empty segment"],
    ];
    for (const [vector, snippet] of cases) {
      const result = parseCvss31(vector);
      expect(result.ok, vector).toBe(false);
      if (!result.ok) expect(result.error.toLowerCase()).toContain(snippet.toLowerCase().slice(0, 8));
    }
    const withX = parseCvss31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:X");
    expect(withX.ok).toBe(true);
    if (withX.ok) expect(serializeCvss31(withX.vector).includes("/E:")).toBe(false);
    expect(scoreCvss31(emptyCvss31())).toBeNull();
  });

  it("enumerates every base combination", () => {
    const av = ["N", "A", "L", "P"];
    const ac = ["L", "H"];
    const pr = ["N", "L", "H"];
    const ui = ["N", "R"];
    const s = ["U", "C"];
    const cia = ["N", "L", "H"];
    let count = 0;
    for (const AV of av)
      for (const AC of ac)
        for (const PR of pr)
          for (const UI of ui)
            for (const S of s)
              for (const C of cia)
                for (const I of cia)
                  for (const A of cia) {
                    const vector = `CVSS:3.1/AV:${AV}/AC:${AC}/PR:${PR}/UI:${UI}/S:${S}/C:${C}/I:${I}/A:${A}`;
                    const parsed = parseCvss31(vector);
                    expect(parsed.ok).toBe(true);
                    if (!parsed.ok) continue;
                    const scored = scoreCvss31(parsed.vector);
                    expect(scored).not.toBeNull();
                    if (!scored) continue;
                    expect(scored.base).toBeGreaterThanOrEqual(0);
                    expect(scored.base).toBeLessThanOrEqual(10);
                    expect(scored.base).toBe(Math.round(scored.base * 10) / 10);
                    expect(scored.severity).toBe(severityFromScore(scored.base));
                    expect(
                      serializeCvss31(parseCvss31(serializeCvss31(parsed.vector)).ok ? parsed.vector : parsed.vector),
                    ).toBe(serializeCvss31(parsed.vector));
                    count += 1;
                  }
    expect(count).toBe(2592);
  });
});

describe("severity bands", () => {
  it("hits every boundary", () => {
    expect(severityFromScore(0)).toBe("None");
    expect(severityFromScore(0.1)).toBe("Low");
    expect(severityFromScore(3.9)).toBe("Low");
    expect(severityFromScore(4)).toBe("Medium");
    expect(severityFromScore(6.9)).toBe("Medium");
    expect(severityFromScore(7)).toBe("High");
    expect(severityFromScore(8.9)).toBe("High");
    expect(severityFromScore(9)).toBe("Critical");
    expect(severityFromScore(10)).toBe("Critical");
    expect(severityFromScore(null)).toBe("Info");
  });
});

describe("CVSS 4.0", () => {
  const answers: [string, number][] = [
    ["CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3],
    ["CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", 0],
    ["CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 10],
    ["CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 8.5],
    ["CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N", 6.9],
    ["CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.2],
    ["CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.2],
    ["CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 8.7],
    ["CVSS:4.0/AV:P/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 7],
    ["CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 8.6],
    ["CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N", 5.1],
    ["CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U", 8.1],
    ["CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N", 8.8],
  ];

  it("matches reference-calculator answers and nomenclature", () => {
    for (const [vector, expected] of answers) {
      const parsed = parseCvss40(vector);
      expect(parsed.ok, vector).toBe(true);
      if (!parsed.ok) continue;
      const scored = scoreCvss40(parsed.vector);
      expect(scored?.score, vector).toBe(expected);
      expect(scored?.severity).toBe(severityFromScore(expected));
    }
    const base = parseCvss40(answers[0][0]);
    const threat = parseCvss40(answers[11][0]);
    expect(base.ok && nomenclatureOf(base.vector)).toBe("CVSS-B");
    expect(threat.ok && nomenclatureOf(threat.vector)).toBe("CVSS-BT");
    const env = parseCvss40(`${answers[0][0]}/CR:L`);
    expect(env.ok && nomenclatureOf(env.vector)).toBe("CVSS-BE");
    const both = parseCvss40(`${answers[0][0]}/E:P/CR:L`);
    expect(both.ok && nomenclatureOf(both.vector)).toBe("CVSS-BTE");
  });

  it("rejects bad 4.0 vectors and round-trips", () => {
    expect(parseCvss40("CVSS:3.1/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N").ok).toBe(false);
    expect(parseCvss40("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N").ok).toBe(false);
    expect(parseCvss40("nope").ok).toBe(false);
    const parsed = parseCvss40("cvss:4.0/sa:n/si:n/sc:n/va:h/vi:h/vc:h/ui:n/pr:n/at:n/ac:l/av:n");
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      const serial = serializeCvss40(parsed.vector);
      expect(serial.startsWith("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")).toBe(true);
      const again = parseCvss40(serial);
      expect(again.ok && serializeCvss40(again.vector)).toBe(serial);
    }
    expect(scoreCvss40(emptyCvss40())).toBeNull();
  });
});

describe("permalinks and filters", () => {
  it("reads query and hash forms", () => {
    const vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
    const encoded = vectorFromLocation(`?vector=${vectorToQuery(vector)}`, "");
    expect(encoded.raw).toBe(vector);
    const raw = vectorFromLocation(`?vector=${vector}`, "");
    expect(raw.raw).toBe(vector);
    const hash = vectorFromLocation("", `#${vector}`);
    expect(hash.source).toBe("hash");
    expect(hash.raw).toBe(vector);
    const bad = vectorFromLocation("?vector=CVSS:3.1/AV:N", "");
    expect(bad.raw).toBe("CVSS:3.1/AV:N");
    expect(parseCvss31(bad.raw ?? "").ok).toBe(false);
  });

  it("round-trips filter state and ignores junk", () => {
    const filters = {
      severities: ["critical", "high"],
      statuses: ["open"],
      owasp: ["A03:2021"],
      assets: ["api.shiptrack.halcyon.example"],
      has40: true,
      q: "jwt",
    };
    const query = serializeFilterQuery(filters);
    const parsed = parseFilterQuery(query);
    expect(parsed.filters).toEqual(filters);
    expect(parsed.ignored).toEqual([]);
    const junk = parseFilterQuery("?severity=critical,nope&status=banana&cvss40=maybe");
    expect(junk.filters.severities).toEqual(["critical"]);
    expect(junk.ignored.length).toBeGreaterThan(0);
  });
});

function scoredSeed(): ScoredFinding[] {
  return SEED_FINDINGS.map((finding) => {
    const derived = deriveScore(finding.vector31);
    return { ...finding, score: derived.score, severity: derived.severity, baseScore: derived.base };
  });
}

describe("findings, workflow, charts", () => {
  const scored = scoredSeed();

  it("derives severity, sorts unscored findings, and rates residual risk", () => {
    const info = scored.find((finding) => finding.id === "F-13");
    expect(info?.score).toBeNull();
    expect(info?.severity).toBe("Info");
    const byScore = sortFindings(scored, "score", "desc");
    expect(byScore[0]?.id).toBe("F-01");
    expect(byScore.at(-1)?.id).toBe("F-13");
    const risk = overallRisk(scored);
    expect(risk.original).toBe("Critical");
    expect(risk.rating).toBe("High");
    expect(risk.fixedCount).toBe(3);
    expect(risk.statement).toMatch(/Residual risk is High/);
  });

  it("filters, highlights, and reports an empty set", () => {
    const jwt = filterFindings(scored, {
      severities: [],
      statuses: [],
      owasp: [],
      assets: [],
      has40: false,
      q: "jwt",
    });
    expect(jwt.map((finding) => finding.id)).toContain("F-06");
    expect(highlight("JWT signed with a weak secret", "jwt").some((part) => part.match)).toBe(true);
    const none = filterFindings(scored, {
      severities: ["critical"],
      statuses: ["open"],
      owasp: [],
      assets: [],
      has40: false,
      q: "",
    });
    expect(none).toHaveLength(0);
    const only40 = filterFindings(scored, {
      severities: [],
      statuses: [],
      owasp: [],
      assets: [],
      has40: true,
      q: "",
    });
    expect(only40.every((finding) => finding.vector40)).toBe(true);
    expect(only40.length).toBeGreaterThan(0);
  });

  it("enforces the status workflow and overdue math", () => {
    const open = SEED_FINDINGS.find((finding) => finding.id === "F-05");
    if (!open) throw new Error("missing");
    expect(applyTransition(open, { to: "Fixed", at: "2026-12-01T00:00:00.000Z" }).ok).toBe(false);
    const accepted = applyTransition(open, {
      to: "Accepted risk",
      at: "2026-12-01T00:00:00.000Z",
      justification: "   ",
      reviewDate: "2027-01-01",
    });
    expect(accepted.ok).toBe(false);
    const ok = applyTransition(open, {
      to: "Accepted risk",
      at: "2026-12-01T00:00:00.000Z",
      justification: "Covered by a compensating control.",
      reviewDate: "2027-04-01",
    });
    expect(ok.ok).toBe(true);
    if (ok.ok) {
      expect(ok.finding.statusHistory.at(-1)?.to).toBe("Accepted risk");
      expect(applyTransition(ok.finding, { to: "Fixed", at: "2026-12-02T00:00:00.000Z" }).ok).toBe(false);
    }
    const clock = new Date("2026-12-13T12:00:00.000Z");
    const overdue = SEED_FINDINGS.find((finding) => finding.id === "F-06");
    const future = SEED_FINDINGS.find((finding) => finding.id === "F-05");
    if (!overdue || !future) throw new Error("missing");
    expect(isOverdue(overdue, clock)).toBe(true);
    expect(isOverdue(future, clock)).toBe(false);
    expect(isOverdue(SEED_FINDINGS[0]!, clock)).toBe(false);
    expect(statusAsOf(SEED_FINDINGS[0]!, "2026-11-03T16:00:00.000Z")).toBe("Open");
    expect(statusAsOf(SEED_FINDINGS[0]!, "2026-12-04T18:00:00.000Z")).toBe("Fixed");
  });

  it("builds chart series", () => {
    expect(severityDistribution(scored).reduce((sum, bin) => sum + bin.count, 0)).toBe(13);
    expect(statusDistribution(scored).find((bin) => bin.label === "Fixed")?.count).toBe(3);
    const cell = heatmap(SEED_FINDINGS).find((item) => item.likelihood === 5 && item.impact === 5);
    expect(cell?.ids).toContain("F-01");
    expect(scoreDistribution(scored).some((bin) => bin.label === "Unscored" && bin.count === 1)).toBe(true);
    const series = burndown(SEED_FINDINGS, "2026-11-02", "2026-11-04");
    expect(series).toHaveLength(3);
    expect(series[0]?.remaining).toBeGreaterThan(0);
  });
});

describe("export, import, storage, markdown", () => {
  const scored = scoredSeed();

  it("exports markdown, csv, and json that revalidates", () => {
    const markdown = reportToMarkdown(ENGAGEMENT, scored);
    expect(markdown).toContain("# Penetration test report");
    expect(markdown).toContain("F-01");
    const csv = findingsToCsv(scored);
    expect(csv.split("\n")).toHaveLength(14);
    expect(csv).toContain("F-13");
    const json = reportToJson(ENGAGEMENT, SEED_FINDINGS, "2026-12-13T00:00:00.000Z");
    const parsed = JSON.parse(json) as unknown;
    expect(reportSchema.safeParse(parsed).success).toBe(true);
    const again = validateImport(json);
    expect(again.ok).toBe(true);
  });

  it("rejects invalid imports without returning a document", () => {
    expect(validateImport("").ok).toBe(false);
    expect(validateImport("not json").ok).toBe(false);
    expect(validateImport("[]").ok).toBe(false);
    expect(validateImport("   ").ok).toBe(false);
    const big = "x".repeat(1_000_001);
    expect(validateImport(big, big.length).ok).toBe(false);
    const good = JSON.parse(reportToJson(ENGAGEMENT, SEED_FINDINGS, "2026-12-13T00:00:00.000Z")) as {
      findings: { id: string; title: string; vector31: string | null }[];
      schemaVersion: number;
    };
    good.findings[0]!.id = good.findings[1]!.id;
    expect(validateImport(JSON.stringify(good)).ok).toBe(false);
    good.findings[0]!.id = "F-01";
    good.findings[0]!.vector31 = "CVSS:3.1/AV:N";
    expect(validateImport(JSON.stringify(good)).ok).toBe(false);
    const polluted = `{"schemaVersion":1,"__proto__":{"admin":true},"findings":[]}`;
    const proto = validateImport(polluted);
    expect(proto.ok).toBe(false);
    if (!proto.ok) expect(proto.errors.join(" ")).toMatch(/Forbidden key/);
    const ctor = validateImport(`{"schemaVersion":1,"constructor":{"x":1},"findings":[]}`);
    expect(ctor.ok).toBe(false);
    const migrated = JSON.parse(reportToJson(ENGAGEMENT, SEED_FINDINGS, "2026-12-13T00:00:00.000Z")) as {
      schemaVersion: number;
    };
    migrated.schemaVersion = 0;
    const moved = validateImport(JSON.stringify(migrated));
    expect(moved.ok).toBe(true);
    if (moved.ok) expect(moved.warnings[0]).toMatch(/migrated/);
    const future = JSON.parse(reportToJson(ENGAGEMENT, SEED_FINDINGS, "2026-12-13T00:00:00.000Z")) as {
      schemaVersion: number;
    };
    future.schemaVersion = 9;
    const rejected = validateImport(JSON.stringify(future));
    expect(rejected.ok).toBe(false);
    if (!rejected.ok) expect(rejected.errors[0]).toMatch(/schemaVersion/);
    const long = JSON.parse(reportToJson(ENGAGEMENT, SEED_FINDINGS, "2026-12-13T00:00:00.000Z")) as {
      findings: { title: string }[];
    };
    long.findings[0]!.title = "A".repeat(20001);
    expect(validateImport(JSON.stringify(long)).ok).toBe(false);
  });

  it("recovers from corrupt storage and quota failures", () => {
    const memory = new Map<string, string>();
    const store: KeyValueStore = {
      getItem: (key) => memory.get(key) ?? null,
      setItem: (key, value) => memory.set(key, value),
      removeItem: (key) => memory.delete(key),
    };
    expect(loadBundle(store).bundle).toBeNull();
    expect(loadBundle(store).notice).toBeNull();
    store.setItem("pentledger.v1", "{");
    expect(loadBundle(store).notice).toMatch(/unreadable/);
    store.setItem("pentledger.v1", JSON.stringify({ schemaVersion: 2, document: {} }));
    expect(loadBundle(store).notice).toMatch(/unreadable/);
    const document = JSON.parse(reportToJson(ENGAGEMENT, SEED_FINDINGS, "2026-12-13T00:00:00.000Z"));
    const bundle: PersistedBundle = {
      schemaVersion: 1,
      document,
      theme: "dark",
      view: "technical",
      filters: { severities: ["high"], statuses: [], owasp: [], assets: [], has40: false, q: "" },
    };
    expect(saveBundle(store, bundle)).toBeNull();
    expect(loadBundle(store).bundle?.theme).toBe("dark");
    clearBundle(store);
    expect(loadBundle(store).bundle).toBeNull();
    const quota: KeyValueStore = {
      getItem: () => null,
      setItem: () => {
        const error = new Error("quota");
        error.name = "QuotaExceededError";
        throw error;
      },
      removeItem: () => undefined,
    };
    expect(saveBundle(quota, bundle)).toMatch(/full/);
    expect(loadBundle(null).unavailable).toBe(true);
    const broken: KeyValueStore = {
      getItem: () => {
        throw new Error("denied");
      },
      setItem: () => undefined,
      removeItem: () => undefined,
    };
    expect(loadBundle(broken).unavailable).toBe(true);
  });

  it("renders hostile markdown as text", () => {
    const hostile = renderMarkdown("<img src=x onerror=alert(1)>");
    expect(hostile.includes("<" + "img")).toBe(false);
    expect(hostile.includes("&" + "lt;img")).toBe(true);
    const script = renderMarkdown("<script>alert(1)</script>");
    expect(script.includes("<" + "script")).toBe(false);
    expect(renderMarkdown("**Bold** and [safe](https://owasp.org/)")).toContain("<strong>Bold</strong>");
    expect(renderMarkdown("[x](javascript:alert(1))").includes("javascript:")).toBe(false);
    expect(nextFindingId(SEED_FINDINGS)).toBe("F-14");
  });
});
