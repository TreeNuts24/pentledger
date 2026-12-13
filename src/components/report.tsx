import { Link } from "@tanstack/react-router";
import { useEffect, useMemo, useState } from "react";
import { burndown, heatmap, scoreDistribution, severityDistribution, statusDistribution } from "@/lib/charts-data";
import { overallRisk } from "@/lib/findings";
import { findingsToCsv } from "@/lib/report-csv";
import { reportToJson } from "@/lib/report-json";
import { reportToMarkdown } from "@/lib/report-md";
import { SEVERITY_ORDER, type Severity } from "@/lib/severity";
import { ENGAGEMENT, isLocalEdit, useReport } from "@/lib/store";
import { CHECKLIST, GLOSSARY, IN_SCOPE, OUT_OF_SCOPE, PHASES, STRENGTHS, VERSIONS } from "@/data/engagement";
import { BurndownChart, Heatmap, ScoreChart, SeverityChart, StatusChart } from "./charts";
import { ResetDemoButton, SeverityBadge, Markdown } from "./chrome";
import { downloadFile, useScored } from "./report-tools";

function moveView(next: "executive" | "technical", onChange: (view: "executive" | "technical") => void) {
  onChange(next);
  document.getElementById(`view-${next}`)?.focus();
}

function ViewTabs({
  view,
  onChange,
}: {
  view: "executive" | "technical";
  onChange: (view: "executive" | "technical") => void;
}) {
  const order = ["executive", "technical"] as const;
  return (
    <div
      role="tablist"
      aria-label="Report view"
      data-testid="view-toggle"
      className="no-print flex shrink-0 rounded-md border border-border"
      onKeyDown={(event) => {
        const index = order.indexOf(view);
        if (event.key === "ArrowRight" || event.key === "ArrowLeft") {
          event.preventDefault();
          const next = order[(index + (event.key === "ArrowRight" ? 1 : order.length - 1)) % order.length];
          if (next) moveView(next, onChange);
        }
        if (event.key === "Home") {
          event.preventDefault();
          moveView("executive", onChange);
        }
        if (event.key === "End") {
          event.preventDefault();
          moveView("technical", onChange);
        }
      }}
    >
      {order.map((item) => (
        <button
          key={item}
          type="button"
          role="tab"
          id={`view-${item}`}
          aria-selected={view === item}
          aria-controls={`panel-${item}`}
          tabIndex={view === item ? 0 : -1}
          className={`tap px-3 capitalize ${view === item ? "bg-accent text-accent-fg" : ""}`}
          onClick={() => onChange(item)}
        >
          {item}
        </button>
      ))}
    </div>
  );
}

export function ReportView() {
  const stored = useReport((state) => state.view);
  const setStored = useReport((state) => state.setView);
  const [picked, setPicked] = useState<"executive" | "technical" | null>(null);
  const view = picked ?? stored;
  const scored = useScored();
  const risk = overallRisk(scored);
  const counts = useMemo(() => severityDistribution(scored), [scored]);
  const fixed = scored.filter((finding) => finding.status === "Fixed").length;
  const top = scored
    .filter((finding) => finding.status !== "Fixed" && finding.status !== "Accepted risk")
    .sort((a, b) => (b.score ?? -1) - (a.score ?? -1))
    .slice(0, 3);

  useEffect(() => {
    const param = new URLSearchParams(window.location.search).get("view");
    if (param === "executive" || param === "technical") setPicked(param);
  }, []);

  function setView(next: "executive" | "technical") {
    setPicked(next);
    setStored(next);
    const url = new URL(window.location.href);
    url.searchParams.set("view", next);
    window.history.replaceState(window.history.state, "", `${url.pathname}${url.search}`);
  }

  function printMode(mode: "executive" | "full") {
    const previousTitle = document.title;
    const details = Array.from(document.querySelectorAll("details"));
    const previousOpen = details.map((node) => node.open);
    if (mode === "full") details.forEach((node) => (node.open = true));
    document.body.dataset.print = mode;
    document.title =
      mode === "full"
        ? "Pentledger full report — FICTIONAL – PORTFOLIO DEMONSTRATION"
        : "Pentledger executive summary — FICTIONAL – PORTFOLIO DEMONSTRATION";
    const clear = () => {
      details.forEach((node, index) => {
        node.open = previousOpen[index] ?? false;
      });
      delete document.body.dataset.print;
      document.title = previousTitle;
      window.removeEventListener("afterprint", clear);
    };
    window.addEventListener("afterprint", clear);
    window.print();
  }

  return (
    <article>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <p data-testid="client-name" className="text-xs font-semibold uppercase tracking-wide text-muted">
            {ENGAGEMENT.client}
          </p>
          <h1 data-testid="report-title" className="text-xl font-semibold md:text-2xl">
            Penetration test report
          </h1>
          <p data-testid="value-statement" className="text-sm text-muted">
            Every finding, scored, tracked, and fixed.
          </p>
        </div>
        <ViewTabs view={view} onChange={setView} />
      </div>
      <div className="mt-3 flex flex-wrap items-center gap-3">
        <p data-testid="overall-risk" className="flex items-center gap-2 text-sm">
          <span className="text-muted">Residual risk</span>
          <SeverityBadge severity={risk.rating} />
        </p>
        <p data-testid="progress-bar" className="flex min-w-40 items-center gap-2 text-sm">
          <span>
            {fixed} of {scored.length} fixed
          </span>
          <span className="h-2 w-24 overflow-hidden rounded bg-soft" aria-hidden="true">
            <span
              className="block h-full bg-accent"
              style={{ width: `${(fixed / Math.max(scored.length, 1)) * 100}%` }}
            />
          </span>
        </p>
      </div>
      <ul data-testid="severity-strip" className="mt-3 flex flex-wrap gap-2">
        {counts
          .filter((item) => item.label !== "None")
          .map((item) => (
            <li key={item.label}>
              <Link
                to="/findings"
                search={{ severity: item.label.toLowerCase() }}
                className="tap inline-flex items-center gap-2 rounded-full border border-border px-2"
              >
                <SeverityBadge severity={item.label as Severity} />
                <span className="text-sm tabular-nums">{item.count}</span>
              </Link>
            </li>
          ))}
      </ul>
      <p data-testid="exec-summary" className="mt-3 max-w-3xl text-sm">
        Halcyon Freight asked Pentledger Lab to test the ShipTrack customer portal in an isolated lab during 2–13
        November 2026. Two critical issues, login injection and a default administrator password, were fixed and
        retested. Residual risk is {risk.rating} because high-severity issues are still open or awaiting retest. This
        page is the same report a hiring manager and a security lead can both use.
      </p>
      <div className={view === "executive" ? "showing-executive" : "showing-technical"}>
        <div role="tabpanel" id="panel-executive" aria-labelledby="view-executive" className="exec-only mt-4">
          <section className="grid gap-4 md:grid-cols-2">
            <div>
              <h2 className="font-semibold">Top open business risks</h2>
              <ol className="mt-2 list-decimal space-y-2 pl-5 text-sm">
                {top.map((finding) => (
                  <li key={finding.id}>
                    <Link
                      to="/findings"
                      search={{ finding: finding.id }}
                      className="tap inline-flex items-center underline"
                    >
                      {finding.id} {finding.title}
                    </Link>
                    <p>{finding.businessImpact}</p>
                  </li>
                ))}
              </ol>
            </div>
            <div>
              <h2 className="font-semibold">What to do next</h2>
              <ul className="mt-2 list-disc space-y-1 pl-5 text-sm">
                <li>Finish the file-upload change (F-03) before any wider pilot.</li>
                <li>Close the reset-token retest (F-04) and rotate the token key (F-06).</li>
                <li>Block server-side fetches to lab addresses (F-05).</li>
                <li>Keep the accepted login-throttling risk on the 1 March 2027 review.</li>
              </ul>
            </div>
          </section>
        </div>
        <div role="tabpanel" id="panel-technical" aria-labelledby="view-technical" className="technical-only mt-4">
          <Technical scored={scored} />
        </div>
      </div>
      <div className="no-print mt-6 flex flex-wrap gap-2 text-sm">
        <button
          type="button"
          className="tap rounded-md border border-border px-3"
          onClick={() => printMode("executive")}
        >
          Save executive PDF
        </button>
        <button type="button" className="tap rounded-md border border-border px-3" onClick={() => printMode("full")}>
          Save full PDF
        </button>
        <button
          type="button"
          className="tap rounded-md border border-border px-3"
          onClick={() =>
            downloadFile("pentledger-halcyon-report-2026-12.md", reportToMarkdown(ENGAGEMENT, scored), "text/markdown")
          }
        >
          Download Markdown
        </button>
        <button
          type="button"
          className="tap rounded-md border border-border px-3"
          onClick={() =>
            downloadFile(
              "pentledger-halcyon-report-2026-12.json",
              reportToJson(ENGAGEMENT, useReport.getState().findings, new Date().toISOString()),
              "application/json",
            )
          }
        >
          Download JSON
        </button>
        <button
          type="button"
          className="tap rounded-md border border-border px-3"
          onClick={() => downloadFile("pentledger-halcyon-findings-2026-12.csv", findingsToCsv(scored), "text/csv")}
        >
          Download CSV
        </button>
        <ResetDemoButton />
      </div>
    </article>
  );
}

function Technical({ scored }: { scored: ReturnType<typeof useScored> }) {
  const sections = [
    ["overview", "Assessment overview"],
    ["scope", "Scope"],
    ["method", "Methodology"],
    ["ratings", "Severity ratings"],
    ["summary", "Findings summary"],
    ["technical", "Technical findings"],
    ["roadmap", "Remediation roadmap"],
    ["appendix", "Appendices"],
  ];
  return (
    <div className="technical-only lg:grid lg:grid-cols-[12rem_1fr] lg:gap-6">
      <nav aria-label="On this page" className="no-print mb-4 lg:sticky lg:top-20 lg:self-start">
        <p className="text-xs font-semibold uppercase text-muted">On this page</p>
        <ul className="mt-1 text-sm">
          {sections.map(([id, label]) => (
            <li key={id}>
              <a className="tap inline-flex items-center py-1 underline" href={`#${id}`}>
                {label}
              </a>
            </li>
          ))}
        </ul>
      </nav>
      <div className="flex flex-col gap-8">
        <section id="overview">
          <h2 className="break-before text-xl font-semibold">Assessment overview</h2>
          <p className="mt-2 text-sm">
            {ENGAGEMENT.assessmentType} of {ENGAGEMENT.targetName} for {ENGAGEMENT.client.replace(/\.$/, "")}. Window{" "}
            {ENGAGEMENT.windowStart} to {ENGAGEMENT.windowEnd}. Prepared by {ENGAGEMENT.tester}, {ENGAGEMENT.testerFirm}
            . Report {ENGAGEMENT.reportVersion}. {ENGAGEMENT.confidentiality}.
          </p>
          <ul className="mt-2 text-sm">
            {VERSIONS.map((item) => (
              <li key={item.version}>
                v{item.version} ({item.date}): {item.note}
              </li>
            ))}
          </ul>
        </section>
        <section id="scope">
          <h2 className="text-xl font-semibold">Scope and rules</h2>
          <table className="mt-2 w-full text-sm">
            <caption className="sr-only">In-scope assets</caption>
            <thead>
              <tr>
                <th className="text-left">Asset</th>
                <th className="text-left">Role</th>
              </tr>
            </thead>
            <tbody>
              {IN_SCOPE.map((row) => (
                <tr key={row.asset}>
                  <td className="font-mono">{row.asset}</td>
                  <td>{row.role}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <h3 className="mt-3 font-semibold">Out of scope</h3>
          <ul className="list-disc pl-5 text-sm">
            {OUT_OF_SCOPE.map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ul>
          <p className="mt-2 text-sm">
            Testing ran on weekdays between 09:00 and 18:00 lab time. No denial of service and no social engineering.
            Only synthetic records were used. Emergency stop: Halcyon IT Security Lead, role only, no personal contact
            details. Test accounts: customer, dispatcher, and admin.
          </p>
        </section>
        <section id="method">
          <h2 className="text-xl font-semibold">Methodology</h2>
          <p className="mt-2 text-sm">
            Work followed the OWASP Web Security Testing Guide and the PTES phases. The checklist records what was
            exercised.
          </p>
          <ul className="mt-2 text-sm">
            {CHECKLIST.map((item) => (
              <li key={item.id}>
                {item.id} {item.name}: {item.state}
              </li>
            ))}
          </ul>
          <ol className="mt-3 flex flex-wrap gap-2 text-xs">
            {PHASES.map((phase) => (
              <li key={phase.name} className="rounded border border-border px-2 py-1">
                {phase.name} {phase.start}–{phase.end}
              </li>
            ))}
          </ol>
        </section>
        <section id="ratings">
          <h2 className="text-xl font-semibold">Severity ratings</h2>
          <p className="mt-2 text-sm">
            Scores are computed from the CVSS 3.1 vector. Residual risk is the highest severity still open, in progress,
            or awaiting retest. Fixed and accepted-risk items stay in the original rating and do not raise residual
            risk.
          </p>
          <div className="mt-3 grid gap-3 md:grid-cols-2">
            <SeverityChart data={severityDistribution(scored)} />
            <StatusChart data={statusDistribution(scored)} />
            <ScoreChart data={scoreDistribution(scored)} />
            <Heatmap
              cells={heatmap(scored)}
              onPick={(cell) => {
                window.location.assign(`/findings?heat=${cell.likelihood}x${cell.impact}`);
              }}
            />
            <BurndownChart data={burndown(scored, "2026-11-02", "2026-12-13")} />
          </div>
        </section>
        <section id="summary">
          <h2 className="text-xl font-semibold">Strengths and summary</h2>
          <ul className="mt-2 list-disc pl-5 text-sm">
            {STRENGTHS.map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ul>
          <div className="mt-3 overflow-x-auto" tabIndex={0} aria-label="Findings summary">
            <table className="w-full min-w-[36rem] text-sm">
              <caption className="sr-only">Findings by severity</caption>
              <thead>
                <tr>
                  <th className="text-left">ID</th>
                  <th className="text-left">Title</th>
                  <th className="text-left">Severity</th>
                  <th className="text-left">CVSS</th>
                  <th className="text-left">Status</th>
                </tr>
              </thead>
              <tbody>
                {scored.map((finding) => (
                  <tr key={finding.id}>
                    <td>{finding.id}</td>
                    <td>{finding.title}</td>
                    <td>
                      <SeverityBadge severity={finding.severity} />
                    </td>
                    <td>{finding.score === null ? "n/a" : finding.score.toFixed(1)}</td>
                    <td>{finding.status}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
        <section id="technical" className="flex flex-col gap-3">
          <h2 className="text-xl font-semibold">Technical findings</h2>
          {scored.map((finding) => (
            <details
              key={finding.id}
              id={finding.id}
              className="keep rounded-lg border border-border bg-surface p-3"
              ref={(node) => {
                if (node && !node.dataset.ready && (finding.severity === "Critical" || finding.severity === "High")) {
                  node.open = true;
                  node.dataset.ready = "1";
                }
              }}
            >
              <summary className="cursor-pointer font-medium">
                {finding.id} {finding.title}
              </summary>
              <div className="mt-2 text-sm">
                <h3 className="text-lg font-semibold">
                  {finding.id} {finding.title}
                </h3>
                <p className="mt-1">
                  Status: {finding.status}
                  {finding.score === null ? "" : ` · CVSS ${finding.score.toFixed(1)}`}
                  {finding.targetDate ? ` · target ${finding.targetDate}` : ""}
                </p>
                <div className="mt-2">
                  <Markdown source={finding.summary} />
                </div>
                <p className="mt-2">
                  <strong>What this means for Halcyon. </strong>
                </p>
                <Markdown source={finding.businessImpact} />
                <h4 className="mt-3 font-semibold">Technical description</h4>
                <Markdown source={finding.technical} />
                <h4 className="mt-3 font-semibold">Reproduction</h4>
                <Markdown source={finding.reproduction} />
                {finding.evidence.map((panel) => (
                  <div key={panel.title} className="mt-2">
                    <p className="text-xs font-semibold uppercase">
                      {panel.title} <span className="rounded bg-soft px-1">sanitized</span>
                    </p>
                    <pre className="evidence">{panel.lines.join("\n")}</pre>
                  </div>
                ))}
                <h4 className="mt-3 font-semibold">Remediation</h4>
                <p>Short term: {finding.remediationShort}</p>
                <p>Long term: {finding.remediationLong}</p>
                <h4 className="mt-3 font-semibold">Retest</h4>
                <p>{finding.retestNotes.trim() ? finding.retestNotes : "No retest notes recorded."}</p>
                {isLocalEdit(finding) ? <p className="mt-1 text-xs uppercase">Local edits</p> : null}
              </div>
            </details>
          ))}
        </section>
        <section id="roadmap">
          <h2 className="text-xl font-semibold">Remediation roadmap</h2>
          <h3 className="mt-2 font-semibold">Immediate, 0–7 days</h3>
          <p className="text-sm">F-03 file upload, F-04 reset token, F-05 request forgery, F-06 token secret.</p>
          <h3 className="mt-2 font-semibold">Short term, 30 days</h3>
          <p className="text-sm">F-07 object authorization, F-08 library upgrade, F-10 error pages, F-11 headers.</p>
          <h3 className="mt-2 font-semibold">Long term, 90 days</h3>
          <p className="text-sm">
            Review the accepted login-throttling risk (F-12) and remove the version banner (F-13).
          </p>
        </section>
        <section id="appendix">
          <h2 className="text-xl font-semibold">Appendices</h2>
          <p className="mt-2 text-sm">
            Severity bands follow CVSS: None 0.0, Low 0.1–3.9, Medium 4.0–6.9, High 7.0–8.9, Critical 9.0–10.0.
            Informational findings have no vector. CVSS 3.1 is primary. CVSS 4.0 is shown when a supplementary vector
            exists.
          </p>
          <p className="mt-2 text-sm">
            Tools were an intercepting proxy, a directory brute-forcer, and custom scripts. No exploit instructions are
            included.
          </p>
          <dl className="mt-2 text-sm">
            {GLOSSARY.map((item) => (
              <div key={item.term}>
                <dt className="font-semibold">{item.term}</dt>
                <dd>{item.meaning}</dd>
              </div>
            ))}
          </dl>
          <p className="mt-2 text-xs text-muted">Bands shown for reference: {SEVERITY_ORDER.join(", ")}.</p>
        </section>
      </div>
    </div>
  );
}
