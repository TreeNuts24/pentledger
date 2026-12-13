import { CHECKLIST, ENGAGEMENT, IN_SCOPE, OUT_OF_SCOPE, PHASES } from "@/data/engagement";

export function MethodologyView() {
  return (
    <article className="flex flex-col gap-8">
      <header>
        <h1 className="text-2xl font-semibold">Methodology</h1>
        <p className="mt-2 max-w-3xl text-sm">
          {ENGAGEMENT.assessmentType} of {ENGAGEMENT.targetName} for {ENGAGEMENT.client}, {ENGAGEMENT.windowStart} to{" "}
          {ENGAGEMENT.windowEnd}. The work followed the OWASP Web Security Testing Guide and the PTES phases. Evidence
          in the report is sanitized. No working attack strings are stored here.
        </p>
      </header>
      <section>
        <h2 className="text-xl font-semibold">Rules of engagement</h2>
        <p className="mt-2 text-sm">
          Weekday testing between 09:00 and 18:00 lab time. No denial of service. No social engineering. Only synthetic
          records. Emergency stop is the Halcyon IT Security Lead (role only). Test accounts: customer, dispatcher, and
          admin.
        </p>
        <div className="mt-3 max-w-full overflow-x-auto" tabIndex={0} aria-label="In-scope assets">
          <table className="w-full text-sm">
            <caption className="sr-only">In-scope assets</caption>
            <thead>
              <tr>
                <th className="text-left">Asset</th>
                <th className="text-left">Role</th>
              </tr>
            </thead>
            <tbody>
              {IN_SCOPE.map((row) => (
                <tr key={row.asset} className="border-t border-border">
                  <td className="py-1 font-mono">{row.asset}</td>
                  <td>{row.role}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <h3 className="mt-4 font-semibold">Out of scope</h3>
        <ul className="mt-1 list-disc pl-5 text-sm">
          {OUT_OF_SCOPE.map((item) => (
            <li key={item}>{item}</li>
          ))}
        </ul>
      </section>
      <section>
        <h2 className="text-xl font-semibold">Checklist</h2>
        <ul className="mt-2 text-sm">
          {CHECKLIST.map((item) => (
            <li key={item.id} className="flex justify-between gap-3 border-b border-border py-1">
              <span>
                {item.id} {item.name}
              </span>
              <span>{item.state}</span>
            </li>
          ))}
        </ul>
      </section>
      <section>
        <h2 className="text-xl font-semibold">Timeline</h2>
        <ol className="mt-3 flex gap-2 overflow-x-auto pb-2 text-sm" tabIndex={0} aria-label="Engagement timeline">
          {PHASES.map((phase) => (
            <li key={phase.name} className="min-w-36 shrink-0 rounded-md border border-border bg-surface p-2">
              <p className="font-semibold">{phase.name}</p>
              <p className="text-muted">
                {phase.start}–{phase.end}
              </p>
            </li>
          ))}
        </ol>
      </section>
      <section>
        <h2 className="text-xl font-semibold">Severity scale</h2>
        <p className="mt-2 text-sm">
          None 0.0, Low 0.1–3.9, Medium 4.0–6.9, High 7.0–8.9, Critical 9.0–10.0. A finding with no vector is
          Informational. Residual risk is the highest severity that is still open, in progress, or awaiting retest.
        </p>
      </section>
      <section>
        <h2 className="text-xl font-semibold">Why CVSS 3.1 is primary</h2>
        <p className="mt-2 max-w-3xl text-sm">
          CVSS 3.1 is the score this report leads with. Most current records and scanner output still carry 3.1, and it
          is the scale a security lead expects to read first. CVSS 4.0 is a second tab and an optional vector on each
          finding. FIRST published 4.0 in November 2023, and a share of new records now include it, but most still do
          not. Showing both keeps the dominant standard and the newer one in the same place.
        </p>
        <p className="mt-2 max-w-3xl text-sm">
          3.1 math follows the FIRST specification, including the Appendix A roundup. 4.0 uses the official macrovector
          lookup ported from the FIRST reference calculator under the BSD-2-Clause license. Supplemental 4.0 metrics do
          not change the number.
        </p>
        <ul className="mt-2 list-disc pl-5 text-sm">
          <li>
            <a href="https://www.first.org/cvss/calculator/3.1">FIRST CVSS 3.1 calculator</a>
          </li>
          <li>
            <a href="https://www.first.org/cvss/v3-1/specification-document">FIRST CVSS 3.1 specification</a>
          </li>
          <li>
            <a href="https://www.first.org/cvss/calculator/4.0">FIRST CVSS 4.0 calculator</a>
          </li>
          <li>
            <a href="https://nvd.nist.gov/vuln-metrics/cvss/v3-calculator">NVD CVSS 3 calculator</a>
          </li>
          <li>
            <a href="https://nvd.nist.gov/vuln-metrics/cvss/v4-calculator">NVD CVSS 4 calculator</a>
          </li>
        </ul>
      </section>
    </article>
  );
}
