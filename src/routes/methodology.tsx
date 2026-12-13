import { createFileRoute } from "@tanstack/react-router";
import { MethodologyView } from "@/components/methodology";

export const Route = createFileRoute("/methodology")({
  head: () => ({
    meta: [{ title: "Methodology · Pentledger" }],
    links: [{ rel: "canonical", href: "https://pentledger.zighresume.com/methodology" }],
  }),
  component: MethodologyView,
});
