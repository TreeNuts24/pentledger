import { deriveScore } from "@/lib/findings";
import { useReport } from "@/lib/store";

export function downloadFile(filename: string, content: string, type: string) {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

export function useScored() {
  const findings = useReport((state) => state.findings);
  return findings.map((finding) => {
    const derived = deriveScore(finding.vector31);
    return { ...finding, score: derived.score, severity: derived.severity, baseScore: derived.base };
  });
}
