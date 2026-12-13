import { reportSchema, type ReportDocument } from "./import-schema";
import type { FilterQuery } from "./permalink";

export const STORAGE_KEY = "pentledger.v1";

export interface KeyValueStore {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

export interface PersistedBundle {
  schemaVersion: 1;
  document: ReportDocument;
  theme: "light" | "dark";
  view: "executive" | "technical";
  filters: FilterQuery;
}

export function defaultFilters(): FilterQuery {
  return { severities: [], statuses: [], owasp: [], assets: [], has40: false, q: "" };
}

export interface LoadResult {
  bundle: PersistedBundle | null;
  notice: string | null;
  unavailable: boolean;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

export function loadBundle(store: KeyValueStore | null): LoadResult {
  if (!store) {
    return {
      bundle: null,
      notice: "Browser storage is unavailable. Edits will not be saved.",
      unavailable: true,
    };
  }
  let raw: string | null = null;
  try {
    raw = store.getItem(STORAGE_KEY);
  } catch {
    return {
      bundle: null,
      notice: "Browser storage is unavailable. Edits will not be saved.",
      unavailable: true,
    };
  }
  if (!raw) return { bundle: null, notice: null, unavailable: false };
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!isRecord(parsed) || parsed.schemaVersion !== 1 || !isRecord(parsed.document)) {
      return {
        bundle: null,
        notice: "Saved data was unreadable and has been reset to the demo report.",
        unavailable: false,
      };
    }
    const document = reportSchema.safeParse(parsed.document);
    if (!document.success) {
      return {
        bundle: null,
        notice: "Saved data was unreadable and has been reset to the demo report.",
        unavailable: false,
      };
    }
    const theme = parsed.theme === "dark" ? "dark" : "light";
    const view = parsed.view === "technical" ? "technical" : "executive";
    const filters = isRecord(parsed.filters) ? coerceFilters(parsed.filters) : defaultFilters();
    return {
      bundle: { schemaVersion: 1, document: document.data, theme, view, filters },
      notice: null,
      unavailable: false,
    };
  } catch {
    return {
      bundle: null,
      notice: "Saved data was unreadable and has been reset to the demo report.",
      unavailable: false,
    };
  }
}

function coerceFilters(value: Record<string, unknown>): FilterQuery {
  const list = (key: string) =>
    Array.isArray(value[key]) ? value[key].filter((item) => typeof item === "string") : [];
  return {
    severities: list("severities") as string[],
    statuses: list("statuses") as string[],
    owasp: list("owasp") as string[],
    assets: list("assets") as string[],
    has40: value.has40 === true,
    q: typeof value.q === "string" ? value.q : "",
  };
}

export function saveBundle(store: KeyValueStore | null, bundle: PersistedBundle): string | null {
  if (!store) return "Browser storage is unavailable. Edits will not be saved.";
  try {
    store.setItem(STORAGE_KEY, JSON.stringify(bundle));
    return null;
  } catch (error) {
    const name = error instanceof Error ? error.name : "";
    if (name === "QuotaExceededError" || name === "NS_ERROR_DOM_QUOTA_REACHED") {
      return "Browser storage is full. Changes stay in this tab only.";
    }
    return "Browser storage is unavailable. Edits will not be saved.";
  }
}

export function clearBundle(store: KeyValueStore | null): void {
  if (!store) return;
  try {
    store.removeItem(STORAGE_KEY);
  } catch {
    /* memory-only mode */
  }
}
