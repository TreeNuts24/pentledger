import { useId, useState, type ReactNode } from "react";
import type { BurndownPoint, HeatCell, NamedCount, ScoreBin } from "@/lib/charts-data";

function Frame({ title, children, table }: { title: string; children: ReactNode; table: ReactNode }) {
  const [showTable, setShowTable] = useState(false);
  const id = useId();
  return (
    <figure className="rounded-lg border border-border bg-surface p-3">
      <div className="mb-2 flex items-center justify-between gap-2">
        <figcaption id={id} className="font-semibold">
          {title}
        </figcaption>
        <button type="button" className="tap text-sm underline" onClick={() => setShowTable((value) => !value)}>
          {showTable ? "Show chart" : "Show table"}
        </button>
      </div>
      {showTable ? table : <div aria-labelledby={id}>{children}</div>}
    </figure>
  );
}

const SEVERITY_FILL: Record<string, string> = {
  Critical: "var(--pl-critical)",
  High: "var(--pl-high)",
  Medium: "var(--pl-medium)",
  Low: "var(--pl-low)",
  Info: "var(--pl-info)",
  None: "var(--pl-muted)",
};

const STATUS_FILL: Record<string, string> = {
  Open: "var(--pl-high)",
  "In progress": "var(--pl-medium)",
  Fixed: "var(--pl-accent)",
  Retest: "var(--pl-low)",
  "Accepted risk": "var(--pl-info)",
};

export function SeverityChart({ data }: { data: NamedCount[] }) {
  const max = Math.max(1, ...data.map((item) => item.count));
  return (
    <Frame
      title="Findings by severity"
      table={
        <table className="w-full text-sm">
          <caption className="sr-only">Findings by severity</caption>
          <tbody>
            {data.map((item) => (
              <tr key={item.label}>
                <th className="text-left font-medium">{item.label}</th>
                <td>{item.count}</td>
              </tr>
            ))}
          </tbody>
        </table>
      }
    >
      <div className="flex flex-col gap-2" role="img" aria-label="Bar chart of findings by severity">
        {data.map((item) => (
          <div key={item.label} className="grid grid-cols-[6.5rem_1fr_2rem] items-center gap-2 text-sm">
            <span>{item.label}</span>
            <span className="h-3 overflow-hidden rounded bg-soft">
              <span
                className="block h-3 rounded"
                style={{
                  width: `${(item.count / max) * 100}%`,
                  background: SEVERITY_FILL[item.label] ?? "var(--pl-accent)",
                }}
              />
            </span>
            <span className="tabular-nums">{item.count}</span>
          </div>
        ))}
      </div>
    </Frame>
  );
}

export function StatusChart({ data }: { data: NamedCount[] }) {
  const total = Math.max(
    1,
    data.reduce((sum, item) => sum + item.count, 0),
  );
  let offset = 0;
  return (
    <Frame
      title="Status breakdown"
      table={
        <table className="w-full text-sm">
          <caption className="sr-only">Findings by status</caption>
          <tbody>
            {data.map((item) => (
              <tr key={item.label}>
                <th className="text-left font-medium">{item.label}</th>
                <td>{item.count}</td>
              </tr>
            ))}
          </tbody>
        </table>
      }
    >
      <svg role="img" aria-label="Stacked bar of finding status" viewBox="0 0 320 28" className="h-8 w-full">
        {data.map((item) => {
          const w = (item.count / total) * 320;
          const node = (
            <rect
              key={item.label}
              x={offset}
              y="4"
              width={Math.max(w, 0)}
              height="20"
              fill={STATUS_FILL[item.label] ?? "var(--pl-muted)"}
            >
              <title>{`${item.label}: ${item.count}`}</title>
            </rect>
          );
          offset += w;
          return node;
        })}
      </svg>
      <ul className="mt-2 flex flex-wrap gap-x-3 gap-y-1 text-sm" aria-label="Status legend">
        {data.map((item) => (
          <li key={item.label} className="inline-flex items-center gap-1">
            <span
              className="inline-block h-3 w-3 rounded-sm"
              style={{ background: STATUS_FILL[item.label] ?? "var(--pl-muted)" }}
              aria-hidden="true"
            />
            {item.label} {item.count}
          </li>
        ))}
      </ul>
    </Frame>
  );
}

export function Heatmap({ cells, onPick }: { cells: HeatCell[]; onPick: (cell: HeatCell) => void }) {
  const impacts = [1, 2, 3, 4, 5];
  const likelihoods = [5, 4, 3, 2, 1];
  return (
    <Frame
      title="Likelihood by impact"
      table={
        <table className="w-full text-sm">
          <caption className="sr-only">Likelihood and impact matrix</caption>
          <thead>
            <tr>
              <th>Likelihood</th>
              <th>Impact</th>
              <th>Findings</th>
            </tr>
          </thead>
          <tbody>
            {cells
              .filter((cell) => cell.ids.length)
              .map((cell) => (
                <tr key={`${cell.likelihood}-${cell.impact}`}>
                  <td>{cell.likelihood}</td>
                  <td>{cell.impact}</td>
                  <td>{cell.ids.join(", ")}</td>
                </tr>
              ))}
          </tbody>
        </table>
      }
    >
      <table className="w-full border-separate border-spacing-1 text-center text-xs">
        <caption className="sr-only">Likelihood and impact matrix</caption>
        <thead>
          <tr>
            <th scope="col">
              <span className="sr-only">Likelihood</span>
            </th>
            {impacts.map((impact) => (
              <th key={impact} scope="col" className="font-medium">
                I{impact}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {likelihoods.map((likelihood) => (
            <tr key={likelihood}>
              <th scope="row" className="pr-1 font-medium">
                L{likelihood}
              </th>
              {impacts.map((impact) => {
                const cell = cells.find((item) => item.likelihood === likelihood && item.impact === impact);
                const count = cell?.ids.length ?? 0;
                const visible = count ? cell?.ids.join(" ") : "·";
                const noun = count === 1 ? "finding" : "findings";
                return (
                  <td key={impact}>
                    <button
                      type="button"
                      className="tap no-print w-full rounded border border-border bg-soft px-1 py-2"
                      onClick={() => cell && onPick(cell)}
                      aria-label={`${visible}: likelihood ${likelihood}, impact ${impact}, ${count} ${noun}`}
                    >
                      {visible}
                    </button>
                    <span className="print-only">{visible}</span>
                  </td>
                );
              })}
            </tr>
          ))}
        </tbody>
      </table>
    </Frame>
  );
}
export function ScoreChart({ data }: { data: ScoreBin[] }) {
  const max = Math.max(1, ...data.map((item) => item.count));
  return (
    <Frame
      title="CVSS score distribution"
      table={
        <table className="w-full text-sm">
          <caption className="sr-only">Score buckets</caption>
          <tbody>
            {data.map((item) => (
              <tr key={item.label}>
                <th className="text-left font-medium">{item.label}</th>
                <td>{item.count}</td>
              </tr>
            ))}
          </tbody>
        </table>
      }
    >
      <svg role="img" aria-label="Histogram of CVSS scores" viewBox="0 0 360 80" className="h-20 w-full">
        {data.map((item, index) => (
          <rect
            key={item.label}
            x={index * 30 + 2}
            y={70 - (item.count / max) * 60}
            width="22"
            height={(item.count / max) * 60}
            fill="currentColor"
            opacity="0.55"
          >
            <title>{`${item.label}: ${item.count}`}</title>
          </rect>
        ))}
      </svg>
    </Frame>
  );
}

export function BurndownChart({ data }: { data: BurndownPoint[] }) {
  const max = Math.max(1, ...data.map((item) => item.remaining));
  const width = 320;
  const height = 100;
  const step = data.length > 1 ? width / (data.length - 1) : width;
  const points = data.map((item, index) => `${index * step},${height - 16 - (item.remaining / max) * 70}`).join(" ");
  const sparse = data.filter((_, index) => index % 7 === 0 || index === data.length - 1);
  return (
    <Frame
      title="Remediation burndown"
      table={
        <table className="w-full text-sm">
          <caption className="sr-only">Open findings over time</caption>
          <tbody>
            {sparse.map((item) => (
              <tr key={item.date}>
                <th className="text-left font-medium">{item.date}</th>
                <td>{item.remaining} still open</td>
              </tr>
            ))}
          </tbody>
        </table>
      }
    >
      <svg
        role="img"
        aria-label="Line chart of remaining open findings"
        viewBox={`0 0 ${width} ${height}`}
        className="h-24 w-full"
      >
        <polyline fill="none" stroke="currentColor" strokeWidth="2" points={points} />
        <text x="0" y={height - 2} fontSize="10" fill="currentColor">
          {data[0]?.date} to {data.at(-1)?.date}
        </text>
      </svg>
    </Frame>
  );
}
