import type { Finding, FindingStatus } from "./types";

const NEXT: Record<FindingStatus, FindingStatus[]> = {
  Open: ["In progress", "Accepted risk"],
  "In progress": ["Fixed", "Open", "Accepted risk"],
  Fixed: ["Retest"],
  Retest: ["Fixed", "Open"],
  "Accepted risk": ["Open"],
};

export function allowedTransitions(from: FindingStatus): FindingStatus[] {
  return NEXT[from];
}

export function transitionReason(from: FindingStatus, to: FindingStatus): string | null {
  if (from === to) return "The finding is already in that status.";
  if (!NEXT[from].includes(to)) {
    return `${from} cannot move directly to ${to}. Allowed: ${NEXT[from].join(", ")}.`;
  }
  return null;
}

export interface TransitionInput {
  to: FindingStatus;
  at: string;
  justification?: string;
  reviewDate?: string;
  note?: string;
}

export function applyTransition(
  finding: Finding,
  input: TransitionInput,
): { ok: true; finding: Finding } | { ok: false; error: string } {
  const blocked = transitionReason(finding.status, input.to);
  if (blocked) return { ok: false, error: blocked };
  if (Number.isNaN(Date.parse(input.at))) return { ok: false, error: "Status time is not a valid date." };
  let justification = finding.acceptedJustification;
  let reviewDate = finding.acceptedReviewDate;
  if (input.to === "Accepted risk") {
    const text = (input.justification ?? "").trim();
    if (!text) return { ok: false, error: "Accepted risk requires a business justification." };
    if (!input.reviewDate || !/^\d{4}-\d{2}-\d{2}$/.test(input.reviewDate)) {
      return { ok: false, error: "Accepted risk requires a review date (YYYY-MM-DD)." };
    }
    justification = text;
    reviewDate = input.reviewDate;
  }
  if (input.to === "Open" && finding.status === "Accepted risk") {
    justification = null;
    reviewDate = null;
  }
  const note = (input.note ?? "").trim();
  const event = {
    at: input.at,
    from: finding.status,
    to: input.to,
    note:
      note || (input.to === "Accepted risk" ? (justification ?? "") : `Moved from ${finding.status} to ${input.to}.`),
  };
  return {
    ok: true,
    finding: {
      ...finding,
      status: input.to,
      acceptedJustification: justification,
      acceptedReviewDate: reviewDate,
      statusHistory: [...finding.statusHistory, event],
    },
  };
}

/** Open, in progress, and awaiting retest still carry residual risk. */
export function isResidual(status: FindingStatus): boolean {
  return status === "Open" || status === "In progress" || status === "Retest";
}

export function isOverdue(finding: Finding, now: Date): boolean {
  if (!finding.targetDate || !isResidual(finding.status)) return false;
  const target = new Date(`${finding.targetDate}T23:59:59.999Z`);
  return now.getTime() > target.getTime();
}

export function statusAsOf(finding: Finding, isoInstant: string): FindingStatus {
  const cutoff = Date.parse(isoInstant);
  let status: FindingStatus = finding.statusHistory[0]?.to ?? finding.status;
  for (const event of finding.statusHistory) {
    if (Date.parse(event.at) <= cutoff) status = event.to;
  }
  return status;
}
