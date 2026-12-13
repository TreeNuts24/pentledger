import type { Engagement } from "@/lib/types";

export const ENGAGEMENT: Engagement = {
  client: "Halcyon Freight Co.",
  testerFirm: "Pentledger Lab",
  tester: "Zigh Ghaykub",
  targetName: "ShipTrack Customer Portal",
  assessmentType: "Grey-box web application and API penetration test",
  windowStart: "2026-11-02",
  windowEnd: "2026-11-13",
  reportVersion: "1.1 retest",
  confidentiality: "FICTIONAL – PORTFOLIO DEMONSTRATION",
};

export const VERSIONS = [
  { version: "0.9", date: "2026-11-16", note: "Draft issued for factual review." },
  { version: "1.0", date: "2026-11-20", note: "Final report." },
  { version: "1.1", date: "2026-12-06", note: "Retest of the critical findings and two high findings." },
];

export const IN_SCOPE = [
  { asset: "shiptrack.halcyon.example", role: "Customer portal" },
  { asset: "api.shiptrack.halcyon.example", role: "Public API" },
  { asset: "admin.shiptrack.halcyon.example", role: "Operations console" },
  { asset: "192.0.2.10", role: "Portal host in the lab" },
  { asset: "198.51.100.20", role: "API host in the lab" },
];

export const OUT_OF_SCOPE = [
  "Corporate email and identity provider",
  "Physical offices, wireless networks, and staff devices",
  "Denial of service and social engineering",
  "Any host outside 192.0.2.0/24 and 198.51.100.0/24",
];

export const STRENGTHS = [
  "The portal redirects cleartext requests to TLS and rejects obsolete protocol versions.",
  "Customer passwords are stored with a modern slow password hash, not reversible encryption.",
  "Privileged actions in the operations console write an audit event with the actor and the time.",
  "The API refuses requests that omit a content type, which blocked two attempted content-type confusions.",
];

export const CHECKLIST = [
  { id: "WSTG-INFO", name: "Information gathering", state: "Tested" },
  { id: "WSTG-CONF", name: "Configuration and deployment", state: "Tested" },
  { id: "WSTG-IDNT", name: "Identity management", state: "Tested" },
  { id: "WSTG-ATHN", name: "Authentication", state: "Tested" },
  { id: "WSTG-ATHZ", name: "Authorization", state: "Tested" },
  { id: "WSTG-SESS", name: "Session management", state: "Tested" },
  { id: "WSTG-INPV", name: "Input validation", state: "Tested" },
  { id: "WSTG-ERRH", name: "Error handling", state: "Tested" },
  { id: "WSTG-CRYP", name: "Cryptography", state: "Tested" },
  { id: "WSTG-BUSL", name: "Business logic", state: "Tested" },
  { id: "WSTG-CLNT", name: "Client-side", state: "Tested" },
  { id: "WSTG-APIT", name: "API testing", state: "Tested" },
  { id: "WSTG-PHYS", name: "Physical and wireless", state: "Not applicable" },
];

export const PHASES = [
  { name: "Pre-engagement", start: "Oct 27", end: "Oct 30" },
  { name: "Recon", start: "Nov 2", end: "Nov 3" },
  { name: "Threat model", start: "Nov 3", end: "Nov 4" },
  { name: "Analysis", start: "Nov 4", end: "Nov 10" },
  { name: "Exploitation", start: "Nov 6", end: "Nov 12" },
  { name: "Reporting", start: "Nov 12", end: "Nov 20" },
  { name: "Retest", start: "Dec 2", end: "Dec 6" },
];

export const GLOSSARY = [
  {
    term: "CVSS",
    meaning: "Common Vulnerability Scoring System. A shared way to turn a weakness into a number and a severity label.",
  },
  { term: "CWE", meaning: "Common Weakness Enumeration. A catalog of software weakness types." },
  { term: "Residual risk", meaning: "The risk that is still open after fixes and accepted exceptions are set aside." },
  { term: "Retest", meaning: "A short follow-up to check whether a fix actually closed the original issue." },
  { term: "Grey box", meaning: "Testing with some legitimate access, such as test accounts, but not the source code." },
];
