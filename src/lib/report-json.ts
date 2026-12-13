import { APP_VERSION, SCHEMA_VERSION, type Engagement, type Finding } from "./types";

export function buildReportDocument(engagement: Engagement, findings: Finding[], generatedAt: string) {
  return {
    schemaVersion: SCHEMA_VERSION,
    generatedAt,
    tool: { name: "Pentledger" as const, version: APP_VERSION },
    cvss: { primary: "3.1" as const, secondary: "4.0" as const },
    engagement,
    findings,
  };
}

export function reportToJson(engagement: Engagement, findings: Finding[], generatedAt: string): string {
  return JSON.stringify(buildReportDocument(engagement, findings, generatedAt), null, 2);
}
