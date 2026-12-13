import { createFileRoute } from "@tanstack/react-router";
import { FindingsView } from "@/components/findings";

type FindingsSearch = {
  severity?: string;
  status?: string;
  q?: string;
  finding?: string;
  heat?: string;
  owasp?: string;
  asset?: string;
  cvss40?: string;
};

function text(value: unknown): string | undefined {
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

export const Route = createFileRoute("/findings")({
  validateSearch: (search: Record<string, unknown>): FindingsSearch => {
    const out: FindingsSearch = {};
    const severity = text(search.severity);
    const status = text(search.status);
    const q = text(search.q);
    const finding = text(search.finding);
    const heat = text(search.heat);
    const owasp = text(search.owasp);
    const asset = text(search.asset);
    const cvss40 = text(search.cvss40);
    if (severity) out.severity = severity;
    if (status) out.status = status;
    if (q) out.q = q;
    if (finding) out.finding = finding;
    if (heat) out.heat = heat;
    if (owasp) out.owasp = owasp;
    if (asset) out.asset = asset;
    if (cvss40) out.cvss40 = cvss40;
    return out;
  },
  head: () => ({
    meta: [{ title: "Findings · Pentledger" }],
    links: [{ rel: "canonical", href: "https://pentledger.zighresume.com/findings" }],
  }),
  component: FindingsView,
});
