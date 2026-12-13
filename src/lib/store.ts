import { create } from "zustand";
import { ENGAGEMENT } from "@/data/engagement";
import { SEED_FINDINGS } from "@/data/findings";
import type { FilterQuery } from "./permalink";
import { buildReportDocument } from "./report-json";
import {
  clearBundle,
  defaultFilters,
  loadBundle,
  saveBundle,
  type KeyValueStore,
  type PersistedBundle,
} from "./storage";
import type { Finding } from "./types";
import { applyTransition, type TransitionInput } from "./workflow";

export interface Notice {
  id: string;
  text: string;
}

function browserStore(): KeyValueStore | null {
  if (typeof window === "undefined") return null;
  try {
    return window.localStorage;
  } catch {
    return null;
  }
}

function cloneSeed(): Finding[] {
  return structuredClone(SEED_FINDINGS);
}

let noticeSeq = 0;

interface ReportState {
  findings: Finding[];
  notices: Notice[];
  view: "executive" | "technical";
  filters: FilterQuery;
  ready: boolean;
  pushNotice: (text: string) => void;
  dismissNotice: (id: string) => void;
  hydrate: () => void;
  persist: () => void;
  setFindings: (findings: Finding[]) => void;
  upsertFinding: (finding: Finding) => void;
  removeFinding: (id: string) => void;
  transition: (id: string, input: TransitionInput) => string | null;
  resetDemo: () => void;
  setView: (view: "executive" | "technical") => void;
  setFilters: (filters: FilterQuery) => void;
}

export const useReport = create<ReportState>((set, get) => ({
  findings: cloneSeed(),
  notices: [],
  view: "executive",
  filters: defaultFilters(),
  ready: false,
  pushNotice: (text) => {
    const id = `n-${(noticeSeq += 1)}`;
    set((state) => ({ notices: [...state.notices.filter((item) => item.text !== text), { id, text }] }));
  },
  dismissNotice: (id) => set((state) => ({ notices: state.notices.filter((item) => item.id !== id) })),
  hydrate: () => {
    if (typeof window === "undefined" || get().ready) return;
    const loaded = loadBundle(browserStore());
    if (loaded.notice) get().pushNotice(loaded.notice);
    if (loaded.bundle) {
      set({
        findings: loaded.bundle.document.findings,
        view: loaded.bundle.view,
        filters: loaded.bundle.filters,
        ready: true,
      });
      document.documentElement.dataset.theme = loaded.bundle.theme;
      return;
    }
    set({ ready: true });
  },
  persist: () => {
    if (typeof window === "undefined") return;
    const theme = document.documentElement.dataset.theme === "dark" ? "dark" : "light";
    const bundle: PersistedBundle = {
      schemaVersion: 1,
      document: buildReportDocument(ENGAGEMENT, get().findings, new Date().toISOString()),
      theme,
      view: get().view,
      filters: get().filters,
    };
    const problem = saveBundle(browserStore(), bundle);
    if (problem) get().pushNotice(problem);
  },
  setFindings: (findings) => {
    set({ findings });
    get().persist();
  },
  upsertFinding: (finding) => {
    const existing = get().findings.some((item) => item.id === finding.id);
    const findings = existing
      ? get().findings.map((item) => (item.id === finding.id ? finding : item))
      : [...get().findings, finding];
    set({ findings });
    get().persist();
  },
  removeFinding: (id) => {
    set({ findings: get().findings.filter((item) => item.id !== id) });
    get().persist();
  },
  transition: (id, input) => {
    const current = get().findings.find((item) => item.id === id);
    if (!current) return "Finding not found.";
    const result = applyTransition(current, input);
    if (!result.ok) return result.error;
    get().upsertFinding(result.finding);
    return null;
  },
  resetDemo: () => {
    clearBundle(browserStore());
    set({ findings: cloneSeed(), filters: defaultFilters(), view: "executive" });
    get().pushNotice("Demo report restored.");
  },
  setView: (view) => {
    set({ view });
    get().persist();
  },
  setFilters: (filters) => {
    set({ filters });
    get().persist();
  },
}));

export function seedSnapshot(id: string): Finding | undefined {
  return SEED_FINDINGS.find((finding) => finding.id === id);
}

export function isLocalEdit(finding: Finding): boolean {
  if (finding.source === "user") return true;
  const seed = seedSnapshot(finding.id);
  if (!seed) return true;
  return JSON.stringify(findingFields(finding)) !== JSON.stringify(findingFields(seed));
}

function findingFields(finding: Finding): Finding {
  return {
    id: finding.id,
    title: finding.title,
    vector31: finding.vector31,
    vector40: finding.vector40,
    assets: finding.assets,
    cwe: finding.cwe,
    cweName: finding.cweName,
    owasp2021: finding.owasp2021,
    owasp2021Url: finding.owasp2021Url,
    owasp2025: finding.owasp2025,
    owasp2025Url: finding.owasp2025Url,
    wstg: finding.wstg,
    wstgUrl: finding.wstgUrl,
    summary: finding.summary,
    businessImpact: finding.businessImpact,
    technical: finding.technical,
    reproduction: finding.reproduction,
    evidence: finding.evidence,
    likelihood: finding.likelihood,
    impact: finding.impact,
    remediationShort: finding.remediationShort,
    remediationLong: finding.remediationLong,
    references: finding.references,
    discovered: finding.discovered,
    status: finding.status,
    ownerRole: finding.ownerRole,
    targetDate: finding.targetDate,
    statusHistory: finding.statusHistory,
    retestNotes: finding.retestNotes,
    acceptedJustification: finding.acceptedJustification,
    acceptedReviewDate: finding.acceptedReviewDate,
    source: finding.source,
  };
}

export { ENGAGEMENT };
