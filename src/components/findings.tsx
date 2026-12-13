import { Link } from "@tanstack/react-router";
import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { TEMPLATES } from "@/data/templates";
import { parseCvss31 } from "@/lib/cvss31";
import { parseCvss40 } from "@/lib/cvss40";
import { filterFindings, highlight, sortFindings, type ScoredFinding } from "@/lib/filters";
import { nextFindingId, retestDiff, deriveScore } from "@/lib/findings";
import { validateImport } from "@/lib/import-schema";
import { parseFilterQuery, serializeFilterQuery, slugStatus, type FilterQuery } from "@/lib/permalink";
import { isLocalEdit, useReport } from "@/lib/store";
import type { Finding } from "@/lib/types";
import { STATUSES } from "@/lib/types";
import { Markdown, Modal, SeverityBadge } from "./chrome";
import { useScored } from "./report-tools";

const EMPTY: FilterQuery = { severities: [], statuses: [], owasp: [], assets: [], has40: false, q: "" };
type SortKey = "id" | "severity" | "score" | "status";

function parts(text: string, query: string) {
  return highlight(text, query).map((part, index) =>
    part.match ? <mark key={index}>{part.text}</mark> : <span key={index}>{part.text}</span>,
  );
}

function breakDots(value: string) {
  return value.replaceAll(".", ".\u200b");
}

let pendingImport = "";

async function readImport(
  file: File,
  setPreview: (value: string | null) => void,
  setErrors: (value: string[]) => void,
) {
  if (file.size > 1_000_000) {
    setErrors(["File is larger than 1000000 bytes."]);
    setPreview(null);
    return;
  }
  const text = await file.text();
  const result = validateImport(text, file.size);
  if (!result.ok) {
    setErrors(result.errors);
    setPreview(null);
    pendingImport = "";
    return;
  }
  pendingImport = text;
  setErrors([]);
  setPreview(
    `${result.document.findings.length} findings, ${result.warnings.length} warnings. Replace the current report?`,
  );
}

function httpProtocol(value: string): string {
  try {
    return new URL(value).protocol;
  } catch {
    return "";
  }
}

function findingFromLocation(): string {
  const hash = /^#(F-\d+)/.exec(window.location.hash);
  if (hash?.[1]) return hash[1];
  return new URLSearchParams(window.location.search).get("finding") ?? "";
}

const overlayStack: HTMLElement[] = [];

function clearOverlayInert() {
  document.querySelectorAll<HTMLElement>("[data-overlay-inert]").forEach((element) => {
    element.inert = false;
    delete element.dataset.overlayInert;
  });
}

function markInertOutside(panel: HTMLElement) {
  clearOverlayInert();
  let node: HTMLElement | null = panel.parentElement ?? panel;
  while (node?.parentElement) {
    for (const sibling of Array.from(node.parentElement.children)) {
      if (sibling === node || !(sibling instanceof HTMLElement)) continue;
      sibling.inert = true;
      sibling.dataset.overlayInert = "1";
    }
    if (node.parentElement === document.body) break;
    node = node.parentElement;
  }
}

function applyTopInert() {
  const top = overlayStack[overlayStack.length - 1];
  if (top) markInertOutside(top);
  else clearOverlayInert();
}

function tabbableInside(root: HTMLElement): HTMLElement[] {
  const selector = "a[href], button, input, select, textarea, summary, [tabindex]";
  return Array.from(root.querySelectorAll<HTMLElement>(selector)).filter((element) => {
    if (element.tabIndex < 0 || element.hasAttribute("disabled")) return false;
    let parent: HTMLElement | null = element.parentElement;
    while (parent && parent !== root) {
      if (parent.tagName === "DETAILS" && !(parent as HTMLDetailsElement).open) {
        const summary = parent.querySelector("summary");
        if (!summary?.contains(element)) return false;
      }
      parent = parent.parentElement;
    }
    return true;
  });
}

function Overlay({
  labelId,
  testId,
  onClose,
  blockEscape,
  focusKey,
  children,
}: {
  labelId: string;
  testId?: string;
  onClose: () => void;
  blockEscape?: boolean;
  focusKey: string;
  children: ReactNode;
}) {
  const panelRef = useRef<HTMLDivElement>(null);
  const closeRef = useRef(onClose);
  const blockRef = useRef(blockEscape);
  closeRef.current = onClose;
  blockRef.current = blockEscape;
  useEffect(() => {
    const panel = panelRef.current;
    if (!panel) return;
    overlayStack.push(panel);
    applyTopInert();
    const previous = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => {
      const index = overlayStack.lastIndexOf(panel);
      if (index >= 0) overlayStack.splice(index, 1);
      applyTopInert();
      document.body.style.overflow = previous;
    };
  }, []);
  useEffect(() => {
    const panel = panelRef.current;
    panel?.querySelector<HTMLElement>("h2")?.focus();
    const onKey = (event: KeyboardEvent) => {
      if (!panel || overlayStack[overlayStack.length - 1] !== panel) return;
      if (event.key === "Escape") {
        if (blockRef.current) return;
        event.preventDefault();
        closeRef.current();
        return;
      }
      if (event.key !== "Tab") return;
      const items = tabbableInside(panel);
      const first = items[0];
      const last = items[items.length - 1];
      if (!first || !last) {
        event.preventDefault();
        panel.focus();
        return;
      }
      const active = document.activeElement;
      const index = active instanceof HTMLElement ? items.indexOf(active) : -1;
      event.preventDefault();
      if (event.shiftKey) {
        if (index <= 0) last.focus();
        else items[index - 1]?.focus();
        return;
      }
      if (index === -1 || index >= items.length - 1) first.focus();
      else items[index + 1]?.focus();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [focusKey]);
  return (
    <div className="fixed inset-0 z-[60] flex bg-fg/40" onMouseDown={() => closeRef.current()}>
      <div
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={labelId}
        tabIndex={-1}
        data-testid={testId}
        className="ml-auto h-full w-full overflow-y-auto bg-surface p-4 shadow-xl outline-none lg:max-w-xl"
        onMouseDown={(event) => event.stopPropagation()}
      >
        {children}
      </div>
    </div>
  );
}

export function FindingsView() {
  const scored = useScored();
  const setStoredFilters = useReport((state) => state.setFilters);
  const pushNotice = useReport((state) => state.pushNotice);
  const ready = useReport((state) => state.ready);
  const [filters, setFilters] = useState<FilterQuery>(EMPTY);
  const [sortKey, setSortKey] = useState<SortKey>("severity");
  const [sortDir, setSortDir] = useState<"asc" | "desc">("desc");
  const [ignored, setIgnored] = useState<string[]>([]);
  const [heat, setHeat] = useState<string | null>(null);
  const [active, setActive] = useState<string | null>(null);
  const [editing, setEditing] = useState<Finding | null>(null);
  const [importPreview, setImportPreview] = useState<string | null>(null);
  const [importErrors, setImportErrors] = useState<string[]>([]);
  const [booted, setBooted] = useState(false);
  const [undo, setUndo] = useState<Finding | null>(null);
  const opener = useRef<HTMLElement | null>(null);
  const undoTimer = useRef<number | null>(null);
  const restoreFocus = useRef<HTMLElement | null>(null);
  const historyMode = useRef<"push" | "replace" | "skip">("replace");

  function selectFinding(id: string | null, mode: "push" | "replace" | "skip") {
    historyMode.current = mode;
    setActive(id);
  }

  useEffect(() => {
    if (!ready || booted) return;
    const parsed = parseFilterQuery(window.location.search);
    const hasQuery = window.location.search.length > 1;
    const next = hasQuery ? parsed.filters : useReport.getState().filters;
    setFilters(next);
    setIgnored(parsed.ignored);
    const params = new URLSearchParams(window.location.search);
    const finding = findingFromLocation();
    setHeat(params.get("heat"));
    const rows = useReport.getState().findings;
    if (finding && !rows.some((item) => item.id === finding)) pushNotice(`No finding matches ${finding}.`);
    else if (finding) selectFinding(finding, "replace");
    if (parsed.ignored.length) pushNotice(`Ignored invalid filter values: ${parsed.ignored.join(", ")}.`);
    setBooted(true);
  }, [ready, booted, pushNotice]);

  useEffect(() => {
    const onNav = () => {
      const parsed = parseFilterQuery(window.location.search);
      const params = new URLSearchParams(window.location.search);
      const requested = findingFromLocation();
      historyMode.current = "skip";
      setFilters(parsed.filters);
      setStoredFilters(parsed.filters);
      setHeat(params.get("heat"));
      const rows = useReport.getState().findings;
      if (requested && !rows.some((item) => item.id === requested)) {
        pushNotice(`No finding matches ${requested}.`);
        setActive(null);
        return;
      }
      setActive(requested || null);
    };
    window.addEventListener("hashchange", onNav);
    window.addEventListener("popstate", onNav);
    return () => {
      window.removeEventListener("hashchange", onNav);
      window.removeEventListener("popstate", onNav);
    };
  }, [pushNotice, setStoredFilters]);

  useEffect(() => {
    if (active) return;
    const back = restoreFocus.current;
    if (!back) return;
    restoreFocus.current = null;
    back.focus();
  }, [active]);

  useEffect(() => {
    if (!booted) return;
    const params = new URLSearchParams(serializeFilterQuery(filters).replace(/^\?/, ""));
    if (heat) params.set("heat", heat);
    if (active) params.set("finding", active);
    const search = params.toString();
    const hash = active ? `#${active}` : "";
    const next = `${search ? `/findings?${search}` : "/findings"}${hash}`;
    const current = `${window.location.pathname}${window.location.search}${window.location.hash}`;
    const mode = historyMode.current;
    historyMode.current = "replace";
    if (current === next || mode === "skip") return;
    const update = mode === "push" ? window.history.pushState : window.history.replaceState;
    update.call(window.history, window.history.state, "", next);
  }, [booted, filters, heat, active]);

  function writeFilters(next: FilterQuery) {
    setFilters(next);
    setStoredFilters(next);
  }

  function onSort(key: SortKey) {
    if (key === sortKey) setSortDir((dir) => (dir === "desc" ? "asc" : "desc"));
    else {
      setSortKey(key);
      setSortDir("desc");
    }
  }

  function openFinding(id: string, trigger: HTMLElement) {
    opener.current = trigger;
    selectFinding(id, "push");
  }

  function closeFinding() {
    restoreFocus.current = opener.current;
    selectFinding(null, "push");
  }

  function queueUndo(finding: Finding) {
    if (undoTimer.current) window.clearTimeout(undoTimer.current);
    setUndo(finding);
    undoTimer.current = window.setTimeout(() => {
      setUndo((current) => (current?.id === finding.id ? null : current));
    }, 8000);
  }

  const visible = sortFindings(
    (() => {
      let rows = filterFindings(scored, filters);
      if (heat) {
        const [likelihood, impact] = heat.split("x").map(Number);
        rows = rows.filter((row) => row.likelihood === likelihood && row.impact === impact);
      }
      return rows;
    })(),
    sortKey,
    sortDir,
  );

  const current = visible.find((row) => row.id === active) ?? scored.find((row) => row.id === active) ?? null;
  const index = current ? visible.findIndex((row) => row.id === current.id) : -1;
  const assets = [...new Set(scored.flatMap((row) => row.assets))].sort();

  return (
    <div>
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold">Findings</h1>
          <p className="text-sm text-muted" aria-live="polite">
            {visible.length} finding{visible.length === 1 ? "" : "s"} match.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            className="tap rounded-md border border-border px-3"
            onClick={() => setEditing(blankFinding(nextFindingId(scored)))}
          >
            Add finding
          </button>
          <label className="tap inline-flex cursor-pointer items-center rounded-md border border-border px-3">
            Import JSON
            <input
              className="sr-only"
              type="file"
              accept="application/json,.json"
              data-testid="import-file"
              onChange={(event) => {
                const file = event.target.files?.[0];
                if (file) void readImport(file, setImportPreview, setImportErrors);
                event.currentTarget.value = "";
              }}
            />
          </label>
        </div>
      </div>
      {undo ? (
        <div
          role="status"
          className="mt-3 flex items-center justify-between gap-3 rounded-md border border-border bg-surface px-3 py-2 text-sm"
        >
          <p>{undo.id} was deleted.</p>
          <button
            type="button"
            className="tap underline"
            onClick={() => {
              useReport.getState().upsertFinding(undo);
              setUndo(null);
            }}
          >
            Undo
          </button>
        </div>
      ) : null}
      {ignored.length ? <p className="mt-2 text-sm text-muted">Some filter values in the link were ignored.</p> : null}
      <div
        className="mt-3 rounded-lg border border-dashed border-border p-3 text-sm"
        onDragOver={(event) => event.preventDefault()}
        onDrop={(event) => {
          event.preventDefault();
          const file = event.dataTransfer.files[0];
          if (file) void readImport(file, setImportPreview, setImportErrors);
        }}
      >
        Drop a JSON report here, or use Import JSON. Files over 1 MB are rejected.
      </div>
      {importErrors.length ? (
        <div
          role="alert"
          data-testid="import-error"
          className="mt-3 rounded-md border border-border bg-surface p-3 text-sm"
        >
          <p className="font-semibold">Import failed. Nothing was changed.</p>
          <ul className="mt-1 list-disc pl-5">
            {importErrors.map((error) => (
              <li key={error}>{error}</li>
            ))}
          </ul>
        </div>
      ) : null}
      {importPreview ? (
        <div className="mt-3 rounded-md border border-border bg-surface p-3 text-sm">
          <p>{importPreview}</p>
          <div className="mt-2 flex gap-2">
            <button
              type="button"
              className="tap rounded-md bg-accent px-3 text-accent-fg"
              onClick={() => {
                const raw = (document.getElementById("import-raw") as HTMLTextAreaElement | null)?.value ?? "";
                const result = validateImport(raw);
                if (!result.ok) {
                  setImportErrors(result.errors);
                  setImportPreview(null);
                  return;
                }
                useReport.getState().setFindings(result.document.findings);
                setImportPreview(null);
                pushNotice(`Imported ${result.document.findings.length} findings.`);
              }}
            >
              Replace report
            </button>
            <button
              type="button"
              className="tap rounded-md border border-border px-3"
              onClick={() => setImportPreview(null)}
            >
              Cancel
            </button>
          </div>
          <label className="sr-only" htmlFor="import-raw">
            Imported report JSON
          </label>
          <textarea id="import-raw" className="sr-only" readOnly value={pendingImport} />
        </div>
      ) : null}
      <div className="mt-4 flex flex-wrap gap-2">
        {["critical", "high", "medium", "low", "info"].map((slug) => {
          const on = filters.severities.includes(slug);
          const count = scored.filter((row) => row.severity.toLowerCase() === slug).length;
          return (
            <button
              key={slug}
              type="button"
              aria-pressed={on}
              className={`tap rounded-full border px-3 text-sm capitalize ${on ? "border-accent bg-soft" : "border-border"}`}
              onClick={() => {
                const severities = on
                  ? filters.severities.filter((item) => item !== slug)
                  : [...filters.severities, slug];
                writeFilters({ ...filters, severities });
              }}
            >
              {slug} {count}
            </button>
          );
        })}
        <label className="text-sm">
          <span className="sr-only">Status</span>
          <select
            className="tap rounded-md border border-border bg-surface px-2"
            value={filters.statuses[0] ?? ""}
            onChange={(event) => writeFilters({ ...filters, statuses: event.target.value ? [event.target.value] : [] })}
          >
            <option value="">Any status</option>
            {STATUSES.map((status) => (
              <option key={status} value={slugStatus(status)}>
                {status}
              </option>
            ))}
          </select>
        </label>
        <label className="text-sm">
          <span className="sr-only">Asset</span>
          <select
            className="tap max-w-full rounded-md border border-border bg-surface px-2"
            value={filters.assets[0] ?? ""}
            onChange={(event) => writeFilters({ ...filters, assets: event.target.value ? [event.target.value] : [] })}
          >
            <option value="">Any asset</option>
            {assets.map((asset) => (
              <option key={asset} value={asset}>
                {asset}
              </option>
            ))}
          </select>
        </label>
        <label className="tap inline-flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            checked={filters.has40}
            onChange={(event) => writeFilters({ ...filters, has40: event.target.checked })}
          />
          Has 4.0 vector
        </label>
        <label className="sr-only" htmlFor="finding-search">
          Search findings
        </label>
        <input
          id="finding-search"
          className="tap min-w-40 flex-1 rounded-md border border-border bg-surface px-3"
          placeholder="Search findings"
          value={filters.q}
          onChange={(event) => writeFilters({ ...filters, q: event.target.value })}
        />
        <button
          type="button"
          className="tap text-sm underline"
          onClick={() => {
            setHeat(null);
            writeFilters(EMPTY);
          }}
        >
          Clear filters
        </button>
      </div>
      {visible.length === 0 ? (
        <p className="mt-6 text-sm">
          No findings match.{" "}
          <button
            type="button"
            className="underline"
            onClick={() => {
              setHeat(null);
              writeFilters(EMPTY);
            }}
          >
            Clear filters
          </button>
        </p>
      ) : (
        <>
          <div className="mt-4 hidden max-w-full overflow-x-auto md:block" tabIndex={0} aria-label="Findings table">
            <table className="w-full text-sm">
              <thead>
                <tr>
                  {(["id", "severity", "score", "status"] as const).map((key) => (
                    <th
                      key={key}
                      aria-sort={sortKey === key ? (sortDir === "asc" ? "ascending" : "descending") : "none"}
                      className="whitespace-nowrap px-3 py-2 text-left"
                    >
                      <button type="button" className="underline" onClick={() => onSort(key)}>
                        {key}
                      </button>
                    </th>
                  ))}
                  <th className="px-3 py-2 text-left">Title</th>
                  <th className="whitespace-nowrap px-3 py-2 text-left">CWE</th>
                  <th className="px-3 py-2 text-left">OWASP</th>
                  <th className="px-3 py-2 text-left">Asset</th>
                </tr>
              </thead>
              <tbody>
                {visible.map((row) => (
                  <tr key={row.id} className="border-t border-border">
                    <td className="whitespace-nowrap px-3 py-2">
                      <button
                        type="button"
                        className="underline"
                        onClick={(event) => openFinding(row.id, event.currentTarget)}
                      >
                        {row.id}
                      </button>
                    </td>
                    <td className="px-3 py-2">
                      <SeverityBadge severity={row.severity} />
                    </td>
                    <td className="whitespace-nowrap px-3 py-2">{row.score === null ? "n/a" : row.score.toFixed(1)}</td>
                    <td className="whitespace-nowrap px-3 py-2">{row.status}</td>
                    <td className="px-3 py-2">{parts(row.title, filters.q)}</td>
                    <td className="whitespace-nowrap px-3 py-2">{row.cwe}</td>
                    <td className="px-3 py-2">{row.owasp2021}</td>
                    <td className="max-w-56 px-3 py-2" title={row.assets.join(", ")}>
                      {row.assets.map((asset) => breakDots(asset)).join(", ")}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <ul className="mt-4 flex flex-col gap-3 md:hidden">
            {visible.map((row) => (
              <li key={row.id} className="rounded-lg border border-border bg-surface p-3">
                <button
                  type="button"
                  className="tap text-left"
                  onClick={(event) => openFinding(row.id, event.currentTarget)}
                >
                  <span className="font-semibold">{row.id}</span> {parts(row.title, filters.q)}
                </button>
                <div className="mt-2 flex flex-wrap gap-2 text-sm">
                  <SeverityBadge severity={row.severity} />
                  <span>{row.score === null ? "n/a" : row.score.toFixed(1)}</span>
                  <span>{row.status}</span>
                  <span>{row.cwe}</span>
                </div>
              </li>
            ))}
          </ul>
        </>
      )}
      {current ? (
        <FindingDialog
          finding={current}
          onPrev={index > 0 ? () => selectFinding(visible[index - 1]?.id ?? null, "push") : undefined}
          onNext={
            index >= 0 && index < visible.length - 1
              ? () => selectFinding(visible[index + 1]?.id ?? null, "push")
              : undefined
          }
          onEdit={() => setEditing(current)}
          onClose={closeFinding}
        />
      ) : null}
      {editing ? (
        <Editor
          finding={editing}
          onClose={() => setEditing(null)}
          onDelete={(finding) => {
            useReport.getState().removeFinding(finding.id);
            if (active === finding.id) setActive(null);
            setEditing(null);
            queueUndo(finding);
          }}
        />
      ) : null}
    </div>
  );
}

function FindingDialog({
  finding,
  onPrev,
  onNext,
  onEdit,
  onClose,
}: {
  finding: ScoredFinding;
  onPrev?: () => void;
  onNext?: () => void;
  onEdit: () => void;
  onClose: () => void;
}) {
  const diff = retestDiff(finding, deriveScore(finding.vector31));
  return (
    <Overlay labelId="finding-dialog-title" testId="finding-dialog" onClose={onClose} focusKey={finding.id}>
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2 id="finding-dialog-title" tabIndex={-1} className="text-xl font-semibold outline-none">
            {finding.id} {finding.title}
          </h2>
          <div className="mt-2 flex flex-wrap items-center gap-2">
            <SeverityBadge severity={finding.severity} />
            <span>{finding.score === null ? "Not scored" : `${finding.score.toFixed(1)} CVSS`}</span>
            <span>{finding.status}</span>
            {isLocalEdit(finding) ? <span className="text-xs uppercase">Local edits</span> : null}
          </div>
        </div>
        <button type="button" className="tap underline" onClick={onClose}>
          Close
        </button>
      </div>
      <div className="mt-3 text-sm">
        <Markdown source={finding.summary} />
      </div>
      <div className="mt-2 text-sm">
        <strong>What this means for Halcyon. </strong>
        <Markdown source={finding.businessImpact} />
      </div>
      <p className="mt-2 font-mono text-xs break-all">{finding.vector31 ?? "No CVSS vector"}</p>
      {finding.vector40 ? (
        <p className="font-mono text-xs break-all">CVSS 4.0 (supplementary): {finding.vector40}</p>
      ) : null}
      {diff ? <p className="mt-2 text-sm">{diff}</p> : null}
      <div className="mt-3 flex flex-wrap gap-2">
        {finding.vector31 ? (
          <Link
            className="tap inline-flex items-center rounded-md border border-border px-3"
            to="/calculator"
            search={{ vector: finding.vector31, finding: finding.id }}
          >
            Open in calculator
          </Link>
        ) : null}
        <button type="button" className="tap rounded-md border border-border px-3" onClick={onEdit}>
          Edit
        </button>
        {onPrev ? (
          <button type="button" className="tap rounded-md border border-border px-3" onClick={onPrev}>
            Previous finding
          </button>
        ) : null}
        {onNext ? (
          <button type="button" className="tap rounded-md border border-border px-3" onClick={onNext}>
            Next finding
          </button>
        ) : null}
      </div>
      <details className="mt-4">
        <summary>Technical description</summary>
        <Markdown source={finding.technical} />
      </details>
      <details className="mt-2">
        <summary>Reproduction and evidence</summary>
        <Markdown source={finding.reproduction} />
        {finding.evidence.map((panel) => (
          <div key={panel.title} className="mt-2">
            <p className="text-xs font-semibold uppercase">
              {panel.title} <span className="rounded bg-soft px-1">sanitized</span>
            </p>
            <pre className="evidence">{panel.lines.join("\n")}</pre>
          </div>
        ))}
      </details>
      <details className="mt-2">
        <summary>Remediation and references</summary>
        <p className="text-sm">Short term: {finding.remediationShort}</p>
        <p className="text-sm">Long term: {finding.remediationLong}</p>
        <ul className="mt-2 text-sm">
          {finding.references.map((ref) => (
            <li key={ref.href}>
              <a className="ref-link" href={ref.href} rel="noopener noreferrer">
                {ref.label}
              </a>
            </li>
          ))}
          <li>
            <a
              className="ref-link"
              href={`https://cwe.mitre.org/data/definitions/${finding.cwe.replace("CWE-", "")}.html`}
            >
              {finding.cwe}
            </a>{" "}
            {finding.cweName}
          </li>
          <li>
            <a className="ref-link" href={finding.owasp2021Url}>
              {finding.owasp2021}
            </a>
          </li>
          <li>
            <a className="ref-link" href={finding.owasp2025Url}>
              {finding.owasp2025}
            </a>
          </li>
          <li>
            <a className="ref-link" href={finding.wstgUrl}>
              {finding.wstg}
            </a>
          </li>
        </ul>
      </details>
    </Overlay>
  );
}

function blankFinding(id: string): Finding {
  const now = "2026-11-02T12:00:00.000Z";
  return {
    id,
    title: "New finding",
    vector31: null,
    vector40: null,
    assets: ["shiptrack.halcyon.example"],
    cwe: "CWE-200",
    cweName: "Exposure of Sensitive Information",
    owasp2021: "A05:2021 Security Misconfiguration",
    owasp2021Url: "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",
    owasp2025: "A02:2025 Security Misconfiguration",
    owasp2025Url: "https://owasp.org/Top10/2025/A02_2025-Security_Misconfiguration/",
    wstg: "WSTG-INFO-02",
    wstgUrl: "https://wstg.owasp.org/latest/05-Information_Gathering/02-Fingerprint_Web_Server/",
    summary: "Describe the issue in one or two sentences.",
    businessImpact: "Say what this means for Halcyon Freight.",
    technical: "Technical detail for the engineer.",
    reproduction: "1. High-level step.\n2. Expected observation.",
    evidence: [],
    likelihood: 3,
    impact: 3,
    remediationShort: "Immediate fix.",
    remediationLong: "Durable fix.",
    references: [],
    discovered: "2026-11-02",
    status: "Open",
    ownerRole: "Application owner",
    targetDate: "2026-12-20",
    statusHistory: [{ at: now, from: null, to: "Open", note: "Opened from the editor." }],
    retestNotes: "",
    acceptedJustification: null,
    acceptedReviewDate: null,
    source: "user",
  };
}

function validateDraft(draft: Finding): string[] {
  const errors: string[] = [];
  if (!draft.title.trim()) errors.push("Title is required.");
  if (!draft.summary.trim()) errors.push("Summary is required.");
  if (!/^CWE-\d+$/.test(draft.cwe.trim())) errors.push("CWE must look like CWE-89.");
  if (draft.vector31) {
    const parsed = parseCvss31(draft.vector31);
    if (!parsed.ok) errors.push(parsed.error);
  }
  if (draft.vector40) {
    const parsed = parseCvss40(draft.vector40);
    if (!parsed.ok) errors.push(parsed.error);
  }
  for (const ref of draft.references) {
    if (httpProtocol(ref.href) !== "http:" && httpProtocol(ref.href) !== "https:") {
      errors.push(`Reference must be an http(s) URL: ${ref.href}`);
    }
  }
  if (draft.targetDate && draft.discovered > draft.targetDate)
    errors.push("Target date is before the discovered date.");
  return errors;
}

function Editor({
  finding,
  onClose,
  onDelete,
}: {
  finding: Finding;
  onClose: () => void;
  onDelete: (finding: Finding) => void;
}) {
  const upsert = useReport((state) => state.upsertFinding);
  const [draft, setDraft] = useState<Finding>(finding);
  const [errors, setErrors] = useState<string[]>([]);
  const [referenceUrl, setReferenceUrl] = useState("");
  const [refError, setRefError] = useState<string | null>(null);
  const [confirming, setConfirming] = useState(false);

  function save(event: FormEvent) {
    event.preventDefault();
    const nextErrors = validateDraft(draft);
    setErrors(nextErrors);
    if (nextErrors.length) return;
    upsert(draft);
    onClose();
  }

  function addReference() {
    const href = referenceUrl.trim();
    if (!href) return;
    const protocol = httpProtocol(href);
    if (protocol !== "http:" && protocol !== "https:") {
      setRefError(`Reference must be an http(s) URL: ${href}`);
      return;
    }
    setRefError(null);
    setDraft({ ...draft, references: [...draft.references, { label: href, href }] });
    setReferenceUrl("");
  }

  return (
    <Overlay
      labelId="editor-title"
      testId="finding-editor"
      onClose={onClose}
      blockEscape={confirming}
      focusKey={finding.id}
    >
      <form onSubmit={save}>
        <h2 id="editor-title" tabIndex={-1} className="text-lg font-semibold outline-none">
          {draft.id} editor
        </h2>
        <label className="mt-3 block text-sm">
          Create from template
          <select
            className="mt-1 w-full rounded-md border border-border bg-bg px-2 py-2"
            defaultValue=""
            onChange={(event) => {
              const template = TEMPLATES.find((item) => item.id === event.target.value);
              if (!template) return;
              setDraft({ ...draft, ...template.draft, source: "user" });
            }}
          >
            <option value="">Choose a template</option>
            {TEMPLATES.map((template) => (
              <option key={template.id} value={template.id}>
                {template.name}
              </option>
            ))}
          </select>
        </label>
        <label className="mt-3 block text-sm">
          Title
          <input
            className="mt-1 w-full rounded-md border border-border bg-bg px-2 py-2"
            value={draft.title}
            onChange={(event) => setDraft({ ...draft, title: event.target.value })}
          />
        </label>
        <label className="mt-3 block text-sm">
          CWE
          <input
            className="mt-1 w-full rounded-md border border-border bg-bg px-2 py-2"
            value={draft.cwe}
            onChange={(event) => setDraft({ ...draft, cwe: event.target.value })}
          />
        </label>
        <label className="mt-3 block text-sm">
          CVSS 3.1 vector
          <input
            className="mt-1 w-full rounded-md border border-border bg-bg px-2 py-2 font-mono"
            value={draft.vector31 ?? ""}
            onChange={(event) =>
              setDraft({ ...draft, vector31: event.target.value.trim() ? event.target.value.trim() : null })
            }
          />
        </label>
        <label className="mt-3 block text-sm">
          Summary
          <textarea
            className="mt-1 w-full rounded-md border border-border bg-bg px-2 py-2"
            value={draft.summary}
            onChange={(event) => setDraft({ ...draft, summary: event.target.value })}
          />
        </label>
        <label className="mt-3 block text-sm">
          What this means for Halcyon
          <textarea
            className="mt-1 w-full rounded-md border border-border bg-bg px-2 py-2"
            value={draft.businessImpact}
            onChange={(event) => setDraft({ ...draft, businessImpact: event.target.value })}
          />
        </label>
        <label className="mt-3 block text-sm" htmlFor="reference-url">
          Reference URL
        </label>
        <span className="mt-1 flex gap-2">
          <input
            id="reference-url"
            className="w-full rounded-md border border-border bg-bg px-2 py-2"
            value={referenceUrl}
            aria-invalid={refError ? true : undefined}
            aria-describedby={refError ? "reference-error" : undefined}
            onChange={(event) => setReferenceUrl(event.target.value)}
          />
          <button type="button" className="tap rounded-md border border-border px-3" onClick={addReference}>
            Add
          </button>
        </span>
        {refError ? (
          <p id="reference-error" className="mt-1 text-sm" role="alert">
            {refError}
          </p>
        ) : null}
        {draft.references.length ? (
          <ul className="mt-2 flex flex-col gap-1 text-sm">
            {draft.references.map((ref, index) => (
              <li key={`${ref.href}-${index}`} className="flex items-center justify-between gap-2 break-all">
                <span>{ref.href}</span>
                <button
                  type="button"
                  className="tap shrink-0 underline"
                  aria-label={`Remove reference: ${ref.label || ref.href}`}
                  onClick={() =>
                    setDraft({
                      ...draft,
                      references: draft.references.filter((_, item) => item !== index),
                    })
                  }
                >
                  Remove
                </button>
              </li>
            ))}
          </ul>
        ) : null}
        {errors.length ? (
          <div role="alert" className="mt-3 text-sm">
            <ul className="list-disc pl-5">
              {errors.map((error) => (
                <li key={error}>{error}</li>
              ))}
            </ul>
          </div>
        ) : null}
        <div className="mt-4 flex flex-wrap gap-2">
          <button type="submit" className="tap rounded-md bg-accent px-3 text-accent-fg">
            Save finding
          </button>
          <button
            type="button"
            className="tap rounded-md border border-border px-3"
            onClick={() => {
              const copy = blankFinding(nextFindingId(useReport.getState().findings));
              upsert({ ...draft, id: copy.id, source: "user", title: `${draft.title} copy` });
              onClose();
            }}
          >
            Duplicate
          </button>
          <button
            type="button"
            className="tap rounded-md border border-border px-3"
            onClick={() => setConfirming(true)}
          >
            Delete
          </button>
          <button type="button" className="tap rounded-md border border-border px-3" onClick={onClose}>
            Cancel
          </button>
        </div>
      </form>
      {confirming ? (
        <Modal
          title={`Delete ${draft.id}?`}
          confirmLabel="Delete"
          onCancel={() => setConfirming(false)}
          onConfirm={() => onDelete(draft)}
        >
          This removes the finding from the report. Undo stays available for a few seconds.
        </Modal>
      ) : null}
    </Overlay>
  );
}
