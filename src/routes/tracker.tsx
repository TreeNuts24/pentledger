import { createFileRoute } from "@tanstack/react-router";
import { TrackerView } from "@/components/tracker";

export const Route = createFileRoute("/tracker")({
  head: () => ({
    meta: [{ title: "Tracker · Pentledger" }],
    links: [{ rel: "canonical", href: "https://pentledger.zighresume.com/tracker" }],
  }),
  component: TrackerView,
});
