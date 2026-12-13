import { describe, expect, it } from "vitest";
import { ENGAGEMENT } from "../data/engagement";
import { SEED_FINDINGS } from "../data/findings";
import { parseCvss31 } from "./cvss31";
import { resetCvss31Group, serializedCvss31, vectorSearch } from "./cvss-reset";
import { validateImport } from "./import-schema";
import { buildReportDocument } from "./report-json";
import { isLocalEdit } from "./store";
import { renderMarkdown } from "./markdown-safe";
import type { Finding } from "./types";

const SAMPLE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N/E:P/RL:O/RC:R/CR:H/IR:M";

function parsedSample() {
  const parsed = parseCvss31(SAMPLE);
  if (!parsed.ok) throw new Error(parsed.error);
  return parsed.vector;
}

describe("calculator group resets", () => {
  it("removes only the temporal metrics", () => {
    expect(serializedCvss31(resetCvss31Group(parsedSample(), "Temporal"))).toBe(
      "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N/CR:H/IR:M",
    );
  });

  it("removes only the environmental metrics", () => {
    expect(serializedCvss31(resetCvss31Group(parsedSample(), "Environmental"))).toBe(
      "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N/E:P/RL:O/RC:R",
    );
  });

  it("removes only the base metrics", () => {
    expect(serializedCvss31(resetCvss31Group(parsedSample(), "Base"))).toBe("CVSS:3.1/E:P/RL:O/RC:R/CR:H/IR:M");
  });

  it("clears every metric and drops the vector query", () => {
    expect(serializedCvss31(resetCvss31Group(parsedSample(), "all"))).toBe("");
    expect(vectorSearch(`?vector=${encodeURIComponent(SAMPLE)}`, "")).toBe("");
    expect(vectorSearch("?vector=CVSS%3A3.1%2FAV%3AN&finding=F-05", "CVSS:3.1/AV:N")).toBe(
      "?vector=CVSS%3A3.1%2FAV%3AN&finding=F-05",
    );
  });
});

describe("local edits", () => {
  const seed = SEED_FINDINGS.find((finding) => finding.id === "F-05");
  if (!seed) throw new Error("missing F-05");

  it("ignores score fields that are not part of the finding", () => {
    const scored = { ...seed, score: 9.1, severity: "Critical", baseScore: 9.1 };
    expect(isLocalEdit(scored)).toBe(false);
  });

  it("is true after a content change or a user-authored finding", () => {
    expect(isLocalEdit({ ...seed, title: `${seed.title} edited` })).toBe(true);
    expect(isLocalEdit({ ...seed, source: "user" })).toBe(true);
    expect(isLocalEdit({ ...seed, id: "F-99" })).toBe(true);
  });
});

describe("import URL validation", () => {
  function documentWith(change: (finding: Finding) => void): string {
    const findings = structuredClone(SEED_FINDINGS);
    const first = findings[0];
    if (!first) throw new Error("missing seed");
    change(first);
    return JSON.stringify(buildReportDocument(ENGAGEMENT, findings, "2026-12-13T00:00:00.000Z"));
  }

  it("rejects a javascript reference and leaves the caller to apply nothing", () => {
    const result = validateImport(
      documentWith((finding) => {
        finding.references = [{ label: "bad", href: "javascript:alert(1)" }];
      }),
    );
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.errors.join("\n")).toContain("findings[0].references[0].href");
    expect(result.errors.join("\n")).toContain("javascript:alert(1)");
  });

  it("rejects a non-http documentation link", () => {
    const result = validateImport(
      documentWith((finding) => {
        finding.wstgUrl = "data:text/html,hi";
      }),
    );
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.errors.join("\n")).toContain("findings[0].wstgUrl");
  });

  it("still accepts the unmodified demo export", () => {
    const result = validateImport(documentWith(() => undefined));
    expect(result.ok).toBe(true);
  });
});

describe("safe markdown lists", () => {
  it("renders an ordered list", () => {
    expect(renderMarkdown("1. first\n2. second")).toBe("<ol><li>first</li><li>second</li></ol>");
  });

  it("renders an unordered list", () => {
    expect(renderMarkdown("- a\n- b")).toBe("<ul><li>a</li><li>b</li></ul>");
  });

  it("keeps paragraphs and both list types, and still strips unsafe html", () => {
    const mixed = renderMarkdown("Intro\n\n1. first\n2. second\n\n- a\n- b\n\nOutro");
    expect(mixed).toContain("<p>Intro</p>");
    expect(mixed).toContain("<ol><li>first</li><li>second</li></ol>");
    expect(mixed).toContain("<ul><li>a</li><li>b</li></ul>");
    expect(mixed).toContain("<p>Outro</p>");
    const unsafe = renderMarkdown(
      "1. <script>alert(1)</script>\n\n- [x](javascript:alert(1))\n- [y](https://example.com)",
    );
    expect(unsafe).toContain("<ol>");
    expect(unsafe).toContain("<ul>");
    expect(unsafe).not.toContain("<script");
    expect(unsafe).not.toContain("javascript:");
    expect(unsafe).toContain("https://example.com");
    expect(unsafe).toContain("alert(1)");
  });
});
