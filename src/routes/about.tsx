import { createFileRoute } from "@tanstack/react-router";
import { AboutView } from "@/components/about";

export const Route = createFileRoute("/about")({
  head: () => ({
    meta: [{ title: "About · Pentledger" }],
    links: [{ rel: "canonical", href: "https://pentledger.zighresume.com/about" }],
  }),
  component: AboutView,
});
