import { createFileRoute } from "@tanstack/react-router";
import { ReportView } from "@/components/report";

export const Route = createFileRoute("/")({
  head: () => ({
    meta: [{ title: "Report · Pentledger" }],
    links: [{ rel: "canonical", href: "https://pentledger.zighresume.com/" }],
  }),
  component: ReportView,
});
