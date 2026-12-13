import { createFileRoute } from "@tanstack/react-router";
import { CalculatorView } from "@/components/calculator";

type CalculatorSearch = {
  vector?: string;
  finding?: string;
};

export const Route = createFileRoute("/calculator")({
  validateSearch: (search: Record<string, unknown>): CalculatorSearch => {
    const out: CalculatorSearch = {};
    if (typeof search.vector === "string" && search.vector.length > 0) out.vector = search.vector;
    if (typeof search.finding === "string" && search.finding.length > 0) out.finding = search.finding;
    return out;
  },
  head: () => ({
    meta: [{ title: "Calculator · Pentledger" }],
    links: [{ rel: "canonical", href: "https://pentledger.zighresume.com/calculator" }],
  }),
  component: CalculatorView,
});
