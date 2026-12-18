import { Link, useRouterState } from "@tanstack/react-router";
import { CircleAlert, Info, Menu, Moon, OctagonAlert, Shield, Sun, TriangleAlert, X } from "lucide-react";
import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import { renderMarkdown } from "@/lib/markdown-safe";
import type { Severity } from "@/lib/severity";
import { useReport } from "@/lib/store";

const NAV = [
  { to: "/", label: "Report" },
  { to: "/findings", label: "Findings" },
  { to: "/calculator", label: "Calculator" },
  { to: "/tracker", label: "Tracker" },
  { to: "/methodology", label: "Methodology" },
  { to: "/about", label: "About" },
] as const;

export function Mark() {
  return (
    <svg width="22" height="22" viewBox="0 0 22 22" aria-hidden="true" className="shrink-0">
      <rect x="1" y="1" width="20" height="20" rx="4" fill="none" stroke="currentColor" strokeWidth="1.6" />
      <path d="M5 7h12M5 11h12M5 15h7" stroke="currentColor" strokeWidth="1.6" />
      <path d="M15 13.5l1.4 1.4L19 13" fill="none" stroke="currentColor" strokeWidth="1.6" />
    </svg>
  );
}

const ICONS = {
  Critical: OctagonAlert,
  High: TriangleAlert,
  Medium: CircleAlert,
  Low: Info,
  Info: Info,
  None: Info,
} as const;

export function SeverityBadge({ severity }: { severity: Severity }) {
  const Icon = ICONS[severity];
  return (
    <span className={`sev sev-${severity}`}>
      <Icon aria-hidden="true" size={14} />
      {severity}
    </span>
  );
}

export function Markdown({ source }: { source: string }) {
  return <div className="markdown" dangerouslySetInnerHTML={{ __html: renderMarkdown(source) }} />;
}

export function Notices() {
  const notices = useReport((state) => state.notices);
  const dismiss = useReport((state) => state.dismissNotice);
  if (!notices.length) return null;
  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-2 px-4 pt-3">
      {notices.map((notice) => (
        <div
          key={notice.id}
          role="status"
          data-testid="notice"
          className="flex items-start justify-between gap-3 rounded-md border border-border bg-surface px-3 py-2 text-sm"
        >
          <p>{notice.text}</p>
          <button type="button" className="tap shrink-0 underline" onClick={() => dismiss(notice.id)}>
            Dismiss
          </button>
        </div>
      ))}
    </div>
  );
}

export function Modal({
  title,
  children,
  onCancel,
  onConfirm,
  confirmLabel,
}: {
  title: string;
  children: ReactNode;
  onCancel: () => void;
  onConfirm: () => void;
  confirmLabel: string;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const titleId = useId();
  useEffect(() => {
    const node = ref.current;
    const previous = document.activeElement as HTMLElement | null;
    const focusable = () =>
      Array.from(node?.querySelectorAll<HTMLElement>("button, [href], input, select, textarea") ?? []).filter(
        (el) => !el.hasAttribute("disabled"),
      );
    focusable()[0]?.focus();
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        onCancel();
      }
      if (event.key !== "Tab") return;
      const items = focusable();
      if (!items.length) return;
      const first = items[0];
      const last = items[items.length - 1];
      if (!first || !last) return;
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("keydown", onKey);
      previous?.focus();
    };
  }, [onCancel]);
  return (
    <div className="fixed inset-0 z-[70] flex items-center justify-center bg-fg/40 p-4" onMouseDown={onCancel}>
      <div
        ref={ref}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        className="w-full max-w-md rounded-lg border border-border bg-surface p-4 shadow-lg"
        onMouseDown={(event) => event.stopPropagation()}
      >
        <h2 id={titleId} className="text-lg font-semibold">
          {title}
        </h2>
        <div className="mt-2 text-sm">{children}</div>
        <div className="mt-4 flex justify-end gap-2">
          <button type="button" className="tap rounded-md border border-border px-3" onClick={onCancel}>
            Cancel
          </button>
          <button type="button" className="tap rounded-md bg-accent px-3 text-accent-fg" onClick={onConfirm}>
            {confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}

function ThemeButton() {
  const [theme, setTheme] = useState<"light" | "dark">("light");
  const persist = useReport((state) => state.persist);
  useEffect(() => {
    setTheme(document.documentElement.dataset.theme === "dark" ? "dark" : "light");
  }, []);
  return (
    <button
      type="button"
      data-testid="theme-toggle"
      className="tap inline-flex items-center justify-center rounded-md px-2"
      aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
      onClick={() => {
        const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
        document.documentElement.dataset.theme = next;
        setTheme(next);
        persist();
      }}
    >
      {theme === "dark" ? <Sun size={18} aria-hidden="true" /> : <Moon size={18} aria-hidden="true" />}
    </button>
  );
}

export function ResetDemoButton() {
  const [open, setOpen] = useState(false);
  const reset = useReport((state) => state.resetDemo);
  return (
    <>
      <button
        type="button"
        data-testid="reset-demo"
        className="tap rounded-md border border-border px-3"
        onClick={() => setOpen(true)}
      >
        Reset demo
      </button>
      {open ? (
        <Modal
          title="Reset the demo report?"
          confirmLabel="Reset"
          onCancel={() => setOpen(false)}
          onConfirm={() => {
            reset();
            setOpen(false);
          }}
        >
          Local edits, statuses, and filters return to the original Halcyon Freight report.
        </Modal>
      ) : null}
    </>
  );
}

export function AppShell({ children }: { children: ReactNode }) {
  const hydrate = useReport((state) => state.hydrate);
  const path = useRouterState({ select: (state) => state.location.pathname });
  const [open, setOpen] = useState(false);
  const buttonRef = useRef<HTMLButtonElement>(null);
  const panelRef = useRef<HTMLDivElement>(null);
  const menuId = useId();

  useEffect(() => {
    hydrate();
    document.documentElement.dataset.hydrated = "true";
    const onStorage = (event: StorageEvent) => {
      if (event.key === "pentledger.v1") {
        useReport.setState({ ready: false });
        hydrate();
      }
    };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, [hydrate]);

  useEffect(() => {
    setOpen((current) => {
      if (current) buttonRef.current?.focus();
      return false;
    });
  }, [path]);

  useEffect(() => {
    if (!open) return;
    const previous = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setOpen(false);
        buttonRef.current?.focus();
      }
    };
    const onPointer = (event: MouseEvent) => {
      const target = event.target as Node;
      if (panelRef.current?.contains(target) || buttonRef.current?.contains(target)) return;
      setOpen(false);
      buttonRef.current?.focus();
    };
    document.addEventListener("keydown", onKey);
    document.addEventListener("mousedown", onPointer);
    return () => {
      document.body.style.overflow = previous;
      document.removeEventListener("keydown", onKey);
      document.removeEventListener("mousedown", onPointer);
    };
  }, [open]);

  return (
    <>
      <a
        className="skip-link"
        href="#main"
        onClick={(event) => {
          event.preventDefault();
          const main = document.getElementById("main");
          main?.focus();
        }}
      >
        Skip to content
      </a>
      <header data-testid="app-header" className="app-header sticky top-0 z-40 border-b border-border bg-surface">
        <div className="mx-auto flex h-full max-w-6xl items-center gap-2 px-3">
          <Link to="/" className="tap inline-flex items-center gap-2 font-semibold">
            <Mark />
            <span>Pentledger</span>
          </Link>
          <nav aria-label="Primary" className="ml-4 hidden items-center gap-1 md:flex">
            {NAV.map((item) => (
              <Link
                key={item.to}
                to={item.to}
                className="inline-flex h-11 items-center rounded-md px-2 text-sm"
                activeOptions={{ exact: item.to === "/" }}
                activeProps={{
                  className: "inline-flex h-11 items-center rounded-md bg-soft px-2 text-sm font-semibold",
                }}
              >
                {item.label}
              </Link>
            ))}
          </nav>
          <div className="ml-auto flex items-center">
            <ThemeButton />
            <button
              ref={buttonRef}
              type="button"
              className="tap inline-flex items-center justify-center rounded-md px-2 md:hidden"
              aria-label={open ? "Close menu" : "Open menu"}
              aria-expanded={open}
              aria-controls={menuId}
              data-testid="menu-button"
              onClick={() => setOpen((value) => !value)}
            >
              {open ? <X size={20} aria-hidden="true" /> : <Menu size={20} aria-hidden="true" />}
            </button>
          </div>
        </div>
      </header>
      {open ? (
        <div
          id={menuId}
          ref={panelRef}
          data-testid="mobile-menu"
          className="menu-panel fixed inset-x-0 z-40 border-b border-border shadow-lg md:hidden"
          style={{ top: "var(--header-h)" }}
        >
          <nav aria-label="Mobile" className="flex flex-col p-2">
            {NAV.map((item) => (
              <Link
                key={item.to}
                to={item.to}
                className="flex items-center rounded-md px-3 text-base"
                onClick={() => setOpen(false)}
              >
                {item.label}
              </Link>
            ))}
          </nav>
        </div>
      ) : null}
      <p
        data-testid="portfolio-notice"
        className="portfolio-note border-b border-border bg-bg px-4 py-1.5 text-center text-xs text-muted"
      >
        Portfolio project · Fictional lab data
      </p>
      <Notices />
      <main id="main" tabIndex={-1} className="mx-auto w-full max-w-6xl px-4 pb-16 pt-3 outline-none">
        {children}
      </main>
      <footer className="site-footer border-t border-border bg-surface">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center gap-x-4 gap-y-1 px-4 py-3 text-sm">
          <span className="inline-flex items-center gap-2">
            <Shield size={16} aria-hidden="true" /> Built by Zigh Ghaykub
          </span>
          <a
            className="tap inline-flex items-center underline"
            href="https://zighresume.com"
            target="_blank"
            rel="noopener noreferrer"
          >
            Resume
          </a>
          <a className="tap inline-flex items-center underline" href="mailto:zighsecdev@gmail.com">
            Contact
          </a>
        </div>
      </footer>
      <div className="print-banner hidden print:block">Pentledger · FICTIONAL – PORTFOLIO DEMONSTRATION</div>
    </>
  );
}
