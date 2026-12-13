export const STATUSES = ["Open", "In progress", "Fixed", "Retest", "Accepted risk"] as const;
export type FindingStatus = (typeof STATUSES)[number];

export interface EvidencePanel {
  title: string;
  lines: string[];
}

export interface FindingReference {
  label: string;
  href: string;
}

export interface StatusEvent {
  at: string;
  from: FindingStatus | null;
  to: FindingStatus;
  note: string;
}

export interface Finding {
  id: string;
  title: string;
  vector31: string | null;
  vector40: string | null;
  assets: string[];
  cwe: string;
  cweName: string;
  owasp2021: string;
  owasp2021Url: string;
  owasp2025: string;
  owasp2025Url: string;
  wstg: string;
  wstgUrl: string;
  summary: string;
  businessImpact: string;
  technical: string;
  reproduction: string;
  evidence: EvidencePanel[];
  likelihood: 1 | 2 | 3 | 4 | 5;
  impact: 1 | 2 | 3 | 4 | 5;
  remediationShort: string;
  remediationLong: string;
  references: FindingReference[];
  discovered: string;
  status: FindingStatus;
  ownerRole: string;
  targetDate: string | null;
  statusHistory: StatusEvent[];
  retestNotes: string;
  acceptedJustification: string | null;
  acceptedReviewDate: string | null;
  source: "seed" | "user";
}

export interface Engagement {
  client: string;
  testerFirm: string;
  tester: string;
  targetName: string;
  assessmentType: string;
  windowStart: string;
  windowEnd: string;
  reportVersion: string;
  confidentiality: string;
}

export const APP_VERSION = "1.0.0";
export const SCHEMA_VERSION = 1 as const;
