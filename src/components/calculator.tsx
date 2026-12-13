import { useEffect, useId, useState, type KeyboardEvent } from "react";
import {
  CVSS31_METRICS,
  emptyCvss31,
  explainCvss31,
  isBaseComplete,
  parseCvss31,
  scoreCvss31,
  serializeCvss31,
  type Cvss31Vector,
} from "@/lib/cvss31";
import {
  CVSS40_METRICS,
  emptyCvss40,
  explainCvss40,
  isBase40Complete,
  parseCvss40,
  scoreCvss40,
  serializeCvss40,
  type Cvss40Metric,
  type Cvss40Vector,
} from "@/lib/cvss40";
import type { MetricDef as MetricDef31 } from "@/lib/cvss31";
import { resetCvss31Group, resetCvss40Group, serializedCvss31, serializedCvss40, vectorSearch } from "@/lib/cvss-reset";
import { vectorFromLocation } from "@/lib/permalink";
import { SeverityBadge } from "./chrome";
import { useReport } from "@/lib/store";
import { severityFromScore } from "@/lib/severity";

function replaceVector(vector: string) {
  const url = new URL(window.location.href);
  const next = vectorSearch(url.search, vector);
  window.history.replaceState(window.history.state, "", `${url.pathname}${next}`);
}

function focusTab(id: string) {
  document.getElementById(id)?.focus();
}

function MetricGrid<T extends string>({
  metrics,
  value,
  onChange,
  onResetGroup,
}: {
  metrics: {
    id: T;
    name: string;
    group: string;
    help: string;
    values: { id: string; label: string; help: string }[];
  }[];
  value: Record<T, string>;
  onChange: (id: T, next: string) => void;
  onResetGroup: (group: string) => void;
}) {
  const [helpFor, setHelpFor] = useState<string | null>(null);
  const groups = [...new Set(metrics.map((metric) => metric.group))];
  useEffect(() => {
    if (!helpFor) return;
    const onKey = (event: globalThis.KeyboardEvent) => {
      if (event.key !== "Escape") return;
      event.preventDefault();
      const trigger = document.getElementById(`about-${helpFor}`);
      setHelpFor(null);
      trigger?.focus();
    };
    const onDown = (event: MouseEvent) => {
      const field = document.getElementById(`metric-${helpFor}`);
      if (field && event.target instanceof Node && field.contains(event.target)) return;
      const trigger = document.getElementById(`about-${helpFor}`);
      setHelpFor(null);
      const landed =
        event.target instanceof Element
          ? event.target.closest<HTMLElement>("a[href], button, input, select, textarea, summary, [tabindex]")
          : null;
      if (landed && landed.tabIndex >= 0 && landed !== trigger) return;
      trigger?.focus();
    };
    document.addEventListener("keydown", onKey);
    document.addEventListener("mousedown", onDown);
    return () => {
      document.removeEventListener("keydown", onKey);
      document.removeEventListener("mousedown", onDown);
    };
  }, [helpFor]);
  return (
    <div className="flex flex-col gap-6">
      {groups.map((group) => (
        <section key={group}>
          <div className="mb-2 flex items-center justify-between gap-2">
            <h3 className="font-semibold">{group}</h3>
            <button type="button" className="tap text-sm underline" onClick={() => onResetGroup(group)}>
              Reset {group}
            </button>
          </div>
          <div className="flex flex-col gap-4">
            {metrics
              .filter((metric) => metric.group === group)
              .map((metric) => {
                const selected = metric.values.find((item) => item.id === value[metric.id]);
                const helpId = `help-${metric.id}`;
                return (
                  <fieldset key={metric.id} id={`metric-${metric.id}`} className="min-w-0">
                    <legend className="mb-1 flex flex-wrap items-center gap-2 text-sm font-medium">
                      {metric.name}
                      <button
                        type="button"
                        id={`about-${metric.id}`}
                        className="tap rounded border border-border px-2 text-xs"
                        aria-expanded={helpFor === metric.id}
                        aria-controls={helpId}
                        onClick={() => setHelpFor((current) => (current === metric.id ? null : metric.id))}
                      >
                        About
                      </button>
                    </legend>
                    {helpFor === metric.id ? (
                      <p id={helpId} className="mb-2 text-sm text-muted">
                        {metric.help}
                      </p>
                    ) : null}
                    <div className="flex flex-wrap" role="presentation">
                      {metric.values.map((item) => (
                        <label key={item.id} className="seg">
                          <input
                            type="radio"
                            name={metric.id}
                            value={item.id}
                            checked={value[metric.id] === item.id}
                            onChange={() => onChange(metric.id, item.id)}
                          />
                          {item.label}
                        </label>
                      ))}
                    </div>
                    {selected ? <p className="mt-1 text-sm text-muted">{selected.help}</p> : null}
                  </fieldset>
                );
              })}
          </div>
        </section>
      ))}
    </div>
  );
}

export function CalculatorView() {
  const [tab, setTab] = useState<"3.1" | "4.0">("3.1");
  const [vector31, setVector31] = useState<Cvss31Vector>(emptyCvss31());
  const [vector40, setVector40] = useState<Cvss40Vector>(emptyCvss40());
  const [text, setText] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [notes, setNotes] = useState<string[]>([]);
  const [copied, setCopied] = useState("");
  const [linkNotice, setLinkNotice] = useState<string | null>(null);
  const errorId = useId();
  const upsert = useReport((state) => state.upsertFinding);
  const findings = useReport((state) => state.findings);
  const pushNotice = useReport((state) => state.pushNotice);

  useEffect(() => {
    const located = vectorFromLocation(window.location.search, window.location.hash);
    if (!located.raw) return;
    const raw = located.raw;
    if (/^CVSS:4\.0/i.test(raw) || raw.toUpperCase().startsWith("CVSS:4.0")) {
      setTab("4.0");
      const parsed = parseCvss40(raw);
      if (!parsed.ok) {
        setLinkNotice(`That link's CVSS vector was invalid: ${parsed.error} Showing an empty calculator.`);
        setText(raw);
        setError(parsed.error);
        return;
      }
      setVector40(parsed.vector);
      setText(serializeCvss40(parsed.vector));
      setNotes(parsed.notes);
      setError(null);
      return;
    }
    const parsed = parseCvss31(raw);
    if (!parsed.ok) {
      setLinkNotice(`That link's CVSS vector was invalid: ${parsed.error} Showing an empty calculator.`);
      setText(raw);
      setError(parsed.error);
      return;
    }
    setVector31(parsed.vector);
    setText(serializeCvss31(parsed.vector, parsed.version));
    setNotes(parsed.notes);
    setError(null);
  }, []);

  function commit31(next: Cvss31Vector, nextNotes: string[] = []) {
    setVector31(next);
    setText(serializedCvss31(next));
    setNotes(nextNotes);
    setError(null);
    replaceVector(serializedCvss31(next));
  }

  function commit40(next: Cvss40Vector, nextNotes: string[] = []) {
    setVector40(next);
    setText(serializedCvss40(next));
    setNotes(nextNotes);
    setError(null);
    replaceVector(serializedCvss40(next));
  }

  function sync31(next: Cvss31Vector) {
    setVector31(next);
    setError(null);
    if (!isBaseComplete(next)) return;
    const serial = serializeCvss31(next);
    setText(serial);
    replaceVector(serial);
  }

  function sync40(next: Cvss40Vector) {
    setVector40(next);
    setError(null);
    if (!isBase40Complete(next)) return;
    const serial = serializeCvss40(next);
    setText(serial);
    replaceVector(serial);
  }

  function onText(value: string) {
    setText(value);
    const upper = value.toUpperCase();
    if (!value.trim()) {
      setError(null);
      setNotes([]);
      return;
    }
    if (upper.includes("CVSS:4.0")) {
      setTab("4.0");
      focusTab("tab-4.0");
      const parsed = parseCvss40(value);
      if (!parsed.ok) {
        setError(parsed.error);
        setNotes([]);
        setVector40(emptyCvss40());
        return;
      }
      setVector40(parsed.vector);
      setNotes(parsed.notes);
      setError(null);
      replaceVector(serializeCvss40(parsed.vector));
      return;
    }
    if (upper.includes("CVSS:3")) {
      setTab("3.1");
      focusTab("tab-3.1");
      const parsed = parseCvss31(value);
      if (!parsed.ok) {
        setError(parsed.error);
        setNotes([]);
        setVector31(emptyCvss31());
        return;
      }
      setVector31(parsed.vector);
      setNotes(parsed.notes);
      setError(null);
      replaceVector(serializeCvss31(parsed.vector, parsed.version));
      return;
    }
    if (tab === "4.0") {
      const parsed = parseCvss40(value);
      if (!parsed.ok) {
        setError(parsed.error);
        setNotes([]);
        setVector40(emptyCvss40());
        return;
      }
      setVector40(parsed.vector);
      setNotes(parsed.notes);
      setError(null);
      replaceVector(serializeCvss40(parsed.vector));
      return;
    }
    const parsed = parseCvss31(value);
    if (!parsed.ok) {
      setError(parsed.error);
      setNotes([]);
      setVector31(emptyCvss31());
      return;
    }
    setVector31(parsed.vector);
    setNotes(parsed.notes);
    setError(null);
    replaceVector(serializeCvss31(parsed.vector, parsed.version));
  }

  const score31 = error || tab !== "3.1" ? null : scoreCvss31(vector31);
  const score40 = error || tab !== "4.0" ? null : scoreCvss40(vector40);
  const activeScore = tab === "3.1" ? (score31?.base ?? null) : (score40?.score ?? null);
  const activeSeverity = severityFromScore(activeScore);
  const activeVector =
    tab === "3.1"
      ? isBaseComplete(vector31)
        ? serializeCvss31(vector31)
        : ""
      : isBase40Complete(vector40)
        ? serializeCvss40(vector40)
        : "";

  async function copy(label: string, value: string) {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(`${label} copied`);
    } catch {
      setCopied("Copy failed. Select the vector and copy it manually.");
    }
  }

  function onTabsKey(event: KeyboardEvent<HTMLDivElement>) {
    const order = ["3.1", "4.0"] as const;
    const index = order.indexOf(tab);
    let next = tab;
    if (event.key === "ArrowRight" || event.key === "ArrowLeft") {
      event.preventDefault();
      next = order[(index + (event.key === "ArrowRight" ? 1 : -1) + order.length) % order.length] ?? "3.1";
    } else if (event.key === "Home") {
      event.preventDefault();
      next = "3.1";
    } else if (event.key === "End") {
      event.preventDefault();
      next = "4.0";
    } else return;
    setTab(next);
    focusTab(`tab-${next}`);
  }

  const findingId = typeof window === "undefined" ? null : new URLSearchParams(window.location.search).get("finding");

  return (
    <div>
      <h1 className="text-2xl font-semibold">CVSS calculator</h1>
      <p className="mt-1 max-w-3xl text-sm text-muted">
        CVSS 3.1 is the primary score. CVSS 4.0 is supplementary and uses the FIRST reference macrovector method.
      </p>
      {linkNotice ? (
        <div
          role="status"
          data-testid="notice"
          className="mt-3 flex items-start justify-between gap-3 rounded-md border border-border bg-surface px-3 py-2 text-sm"
        >
          <p>{linkNotice}</p>
          <button type="button" className="underline" onClick={() => setLinkNotice(null)}>
            Dismiss
          </button>
        </div>
      ) : null}
      <div role="tablist" aria-label="CVSS version" className="mt-4 flex gap-2" onKeyDown={onTabsKey}>
        {(["3.1", "4.0"] as const).map((item) => (
          <button
            key={item}
            type="button"
            role="tab"
            id={`tab-${item}`}
            aria-selected={tab === item}
            aria-controls={`panel-${item}`}
            tabIndex={tab === item ? 0 : -1}
            className={`tap rounded-md border px-3 ${tab === item ? "border-accent bg-accent text-accent-fg" : "border-border"}`}
            onClick={() => setTab(item)}
          >
            CVSS {item}
          </button>
        ))}
      </div>
      <div className="mt-3 grid items-start gap-4 lg:mt-4 lg:grid-cols-[16rem_1fr] lg:gap-6">
        <div className="order-1 min-w-0 lg:order-2">
          <label className="block text-sm font-medium" htmlFor="vector-input">
            Vector
          </label>
          <input
            id="vector-input"
            data-testid="vector-input"
            className="mt-1 w-full rounded-md border border-border bg-surface px-3 py-2 font-mono text-sm"
            value={text}
            aria-invalid={error ? true : undefined}
            aria-describedby={error ? errorId : undefined}
            onChange={(event) => onText(event.target.value)}
          />
          {error ? (
            <p id={errorId} data-testid="vector-error" className="mt-1 text-sm text-muted">
              {error}
            </p>
          ) : null}
          {notes.length ? <p className="mt-1 text-sm text-muted">{notes.join(" ")}</p> : null}
          <div className="mt-2">
            <button
              type="button"
              className="tap text-sm underline"
              onClick={() => {
                if (tab === "3.1") commit31(resetCvss31Group(vector31, "all"));
                else commit40(resetCvss40Group(vector40, "all"));
              }}
            >
              Reset all
            </button>
          </div>
          <div role="tabpanel" id={`panel-${tab}`} aria-labelledby={`tab-${tab}`} className="mt-3">
            {tab === "3.1" ? (
              <MetricGrid
                metrics={CVSS31_METRICS as MetricDef31[]}
                value={vector31}
                onChange={(id, next) => sync31({ ...vector31, [id]: next })}
                onResetGroup={(group) => commit31(resetCvss31Group(vector31, group))}
              />
            ) : (
              <MetricGrid
                metrics={CVSS40_METRICS}
                value={vector40}
                onChange={(id: Cvss40Metric, next) => sync40({ ...vector40, [id]: next })}
                onResetGroup={(group) => commit40(resetCvss40Group(vector40, group))}
              />
            )}
          </div>
        </div>
        <aside className="order-2 keep rounded-lg border border-border bg-surface p-4 lg:order-1">
          <p className="text-sm text-muted">Score</p>
          <p data-testid="score-value" className="text-5xl font-semibold tabular-nums">
            {activeScore === null ? "—" : activeScore.toFixed(1)}
          </p>
          <div className="mt-2">
            <SeverityBadge severity={activeScore === null ? "None" : activeSeverity} />
          </div>
          {tab === "3.1" && score31 ? (
            <dl className="mt-3 grid grid-cols-2 gap-2 text-sm">
              <dt>Impact</dt>
              <dd>{score31.impact.toFixed(2)}</dd>
              <dt>Exploitability</dt>
              <dd>{score31.exploitability.toFixed(2)}</dd>
              <dt>Temporal</dt>
              <dd>{score31.temporal.toFixed(1)}</dd>
              <dt>Environmental</dt>
              <dd>{score31.environmental.toFixed(1)}</dd>
              <dt>Modified impact</dt>
              <dd>{score31.modifiedImpact.toFixed(2)}</dd>
            </dl>
          ) : null}
          {tab === "4.0" && score40 ? <p className="mt-3 text-sm">Nomenclature: {score40.nomenclature}</p> : null}
          <p className="mt-3 text-sm">
            {error ? "" : tab === "3.1" ? explainCvss31(vector31) : explainCvss40(vector40)}
          </p>
          <div className="mt-3 flex flex-col gap-2">
            <button
              type="button"
              className="tap rounded-md border border-border px-3"
              onClick={() => copy("Vector", activeVector)}
              disabled={!activeVector}
            >
              Copy vector
            </button>
            <button
              type="button"
              className="tap rounded-md border border-border px-3"
              disabled={activeScore === null || !activeVector}
              onClick={() => copy("Summary", `${activeScore?.toFixed(1)} ${activeSeverity} (${activeVector})`)}
            >
              Copy score summary
            </button>
            <button
              type="button"
              className="tap rounded-md border border-border px-3"
              disabled={!activeVector}
              onClick={() =>
                copy("Link", `${window.location.origin}/calculator?vector=${encodeURIComponent(activeVector)}`)
              }
            >
              Copy link
            </button>
            <p aria-live="polite" className="text-sm text-muted">
              {copied}
            </p>
          </div>
          {findingId ? (
            <button
              type="button"
              className="tap mt-3 w-full rounded-md bg-accent px-3 text-accent-fg"
              onClick={() => {
                const finding = findings.find((item) => item.id === findingId);
                if (!finding || !activeVector) return;
                upsert({
                  ...finding,
                  vector31: tab === "3.1" ? activeVector : finding.vector31,
                  vector40: tab === "4.0" ? activeVector : finding.vector40,
                });
                pushNotice(`Saved ${findingId} from the calculator.`);
              }}
            >
              Save to {findingId}
            </button>
          ) : null}
        </aside>
      </div>
    </div>
  );
}
