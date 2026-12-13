import { useEffect, useRef, useState, type FormEvent } from "react";
import { statusDistribution, severityDistribution } from "@/lib/charts-data";
import { retestDiff, deriveScore } from "@/lib/findings";
import type { FindingStatus } from "@/lib/types";
import { STATUSES } from "@/lib/types";
import { allowedTransitions, isOverdue, transitionReason } from "@/lib/workflow";
import { useReport } from "@/lib/store";
import { SeverityChart, StatusChart } from "./charts";
import { SeverityBadge } from "./chrome";
import { useScored } from "./report-tools";

const NOW = () => new Date();

function todayStamp(now = new Date()): string {
  const month = String(now.getMonth() + 1).padStart(2, "0");
  const day = String(now.getDate()).padStart(2, "0");
  return `${now.getFullYear()}-${month}-${day}`;
}

export function TrackerView() {
  const scored = useScored();
  const transition = useReport((state) => state.transition);
  const pushNotice = useReport((state) => state.pushNotice);
  const [draft, setDraft] = useState<{
    id: string;
    justification: string;
    reviewDate: string;
  } | null>(null);
  const [fieldErrors, setFieldErrors] = useState<{ justification?: string; reviewDate?: string }>({});
  const triggerRef = useRef<HTMLElement | null>(null);
  const fixed = scored.filter((finding) => finding.status === "Fixed").length;
  const draftId = draft?.id ?? "";

  function closeDraft() {
    const back = triggerRef.current;
    setDraft(null);
    setFieldErrors({});
    requestAnimationFrame(() => back?.focus());
  }

  useEffect(() => {
    if (!draftId) return;
    document.getElementById("accept-justification")?.focus();
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      event.preventDefault();
      const back = triggerRef.current;
      setDraft(null);
      setFieldErrors({});
      requestAnimationFrame(() => back?.focus());
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [draftId]);

  function commit(id: string, to: FindingStatus, extra?: { justification: string; reviewDate: string }) {
    const error = transition(id, {
      to,
      at: new Date().toISOString(),
      justification: extra?.justification,
      reviewDate: extra?.reviewDate,
    });
    if (error) {
      pushNotice(error);
      return;
    }
    setDraft(null);
    setFieldErrors({});
    pushNotice(`${id} is now ${to}.`);
  }

  function ask(id: string, to: FindingStatus, trigger?: HTMLElement) {
    if (to === "Accepted risk") {
      triggerRef.current = trigger ?? null;
      setFieldErrors({});
      setDraft({ id, justification: "", reviewDate: "" });
      return;
    }
    commit(id, to);
  }

  function submitDraft(event: FormEvent) {
    event.preventDefault();
    if (!draft) return;
    const errors: { justification?: string; reviewDate?: string } = {};
    if (!draft.justification.trim()) errors.justification = "Justification is required.";
    if (!draft.reviewDate || draft.reviewDate < todayStamp()) {
      errors.reviewDate = "Review date must be today or later.";
    }
    setFieldErrors(errors);
    if (errors.justification || errors.reviewDate) {
      const target = errors.justification ? "accept-justification" : "accept-review";
      requestAnimationFrame(() => document.getElementById(target)?.focus());
      return;
    }
    commit(draft.id, "Accepted risk", {
      justification: draft.justification.trim(),
      reviewDate: draft.reviewDate,
    });
  }

  return (
    <div>
      <h1 className="text-2xl font-semibold">Remediation tracker</h1>
      <p className="mt-1 text-sm text-muted" data-testid="progress-bar">
        {fixed} of {scored.length} fixed. Residual items still drive the charts.
      </p>
      <div className="mt-4 grid gap-3 md:grid-cols-2">
        <SeverityChart data={severityDistribution(scored)} />
        <StatusChart data={statusDistribution(scored)} />
      </div>
      <div className="mt-6 hidden gap-3 lg:grid lg:grid-cols-5">
        {STATUSES.map((status) => (
          <section key={status} aria-label={status} className="rounded-lg border border-border bg-surface p-2">
            <h2 className="px-1 text-sm font-semibold">
              {status} <span className="text-muted">{scored.filter((item) => item.status === status).length}</span>
            </h2>
            <ul className="mt-2 flex flex-col gap-2">
              {scored
                .filter((item) => item.status === status)
                .map((finding) => (
                  <li key={finding.id}>
                    <Card finding={finding} onMove={ask} />
                  </li>
                ))}
            </ul>
          </section>
        ))}
      </div>
      <ul className="mt-4 flex flex-col gap-3 lg:hidden">
        {scored.map((finding) => (
          <li key={finding.id} className="rounded-lg border border-border bg-surface p-3">
            <Card finding={finding} onMove={ask} />
          </li>
        ))}
      </ul>
      {draft ? (
        <form className="mt-4 rounded-lg border border-border bg-surface p-4" onSubmit={submitDraft}>
          <h2 className="font-semibold">Accept risk for {draft.id}</h2>
          <p className="mt-1 text-sm text-muted">A business justification and a review date are required.</p>
          <label className="mt-3 block text-sm" htmlFor="accept-justification">
            Justification
          </label>
          <textarea
            id="accept-justification"
            className="mt-1 w-full rounded-md border border-border bg-bg px-2 py-2"
            value={draft.justification}
            aria-invalid={fieldErrors.justification ? true : undefined}
            aria-describedby={fieldErrors.justification ? "accept-justification-error" : undefined}
            onChange={(event) => setDraft({ ...draft, justification: event.target.value })}
          />
          {fieldErrors.justification ? (
            <p id="accept-justification-error" className="mt-1 text-sm" role="alert">
              {fieldErrors.justification}
            </p>
          ) : null}
          <label className="mt-3 block text-sm" htmlFor="accept-review">
            Review date
          </label>
          <input
            id="accept-review"
            type="date"
            className="mt-1 rounded-md border border-border bg-bg px-2 py-2"
            value={draft.reviewDate}
            aria-invalid={fieldErrors.reviewDate ? true : undefined}
            aria-describedby={fieldErrors.reviewDate ? "accept-review-error" : undefined}
            onChange={(event) => setDraft({ ...draft, reviewDate: event.target.value })}
          />
          {fieldErrors.reviewDate ? (
            <p id="accept-review-error" className="mt-1 text-sm" role="alert">
              {fieldErrors.reviewDate}
            </p>
          ) : null}
          <div className="mt-3 flex gap-2">
            <button type="submit" className="tap rounded-md bg-accent px-3 text-accent-fg">
              Accept risk
            </button>
            <button type="button" className="tap rounded-md border border-border px-3" onClick={closeDraft}>
              Cancel
            </button>
          </div>
        </form>
      ) : null}
    </div>
  );
}

function Card({
  finding,
  onMove,
}: {
  finding: ReturnType<typeof useScored>[number];
  onMove: (id: string, to: FindingStatus, trigger?: HTMLElement) => void;
}) {
  const overdue = isOverdue(finding, NOW());
  const allowed = allowedTransitions(finding.status);
  const blocked = STATUSES.filter((status) => status !== finding.status && !allowed.includes(status));
  const diff = retestDiff(finding, deriveScore(finding.vector31));
  return (
    <article className="rounded-md border border-border bg-bg p-2 text-sm">
      <p className="font-semibold">
        {finding.id} {finding.title}
      </p>
      <div className="mt-1 flex flex-wrap items-center gap-1">
        <SeverityBadge severity={finding.severity} />
        {overdue ? <span className="text-xs font-semibold">Overdue</span> : null}
      </div>
      <p className="mt-1 text-muted">
        {finding.ownerRole}
        {finding.targetDate ? ` · target ${finding.targetDate}` : ""}
      </p>
      {diff ? <p className="mt-1">{diff}</p> : null}
      <div className="mt-2 flex flex-col gap-1">
        {allowed.map((status) => (
          <button
            key={status}
            type="button"
            className="tap rounded-md border border-border px-2 text-left"
            aria-label={`Move to ${status} (${finding.id})`}
            onClick={(event) => onMove(finding.id, status, event.currentTarget)}
          >
            Move to {status}
          </button>
        ))}
      </div>
      {blocked.length ? (
        <p className="mt-2 text-xs text-muted">{transitionReason(finding.status, blocked[0] ?? finding.status)}</p>
      ) : null}
    </article>
  );
}
