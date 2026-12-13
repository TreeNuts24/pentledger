import { ResetDemoButton } from "./chrome";

export function AboutView() {
  return (
    <article className="max-w-3xl">
      <h1 className="text-2xl font-semibold">About Pentledger</h1>
      <p className="mt-3 text-sm">
        A penetration test is a structured attempt to find the ways a system can be misused, done with permission and a
        written scope. This site is that kind of report for a fictional logistics company, Halcyon Freight, and its
        isolated training portal, ShipTrack.
      </p>
      <p className="mt-3 text-sm">
        The first screen is written so a non-technical reader can see the residual risk, what was already fixed, and
        what still matters. Each finding then opens into the score, the business effect, a sanitized reproduction, and a
        fix. Nothing here is a live customer system, and the evidence is redacted on purpose.
      </p>
      <p className="mt-3 text-sm">
        The workbench shows CVSS 3.1 as the primary score and CVSS 4.0 beside it, plus a tracker that changes the charts
        when a status moves. Filters and calculator links can be shared. Edits stay in this browser.
      </p>
      <h2 className="mt-6 text-xl font-semibold">How this report stays ethical</h2>
      <p className="mt-2 text-sm">
        The client is fictional. The hosts use the reserved example name and documentation addresses only. Reproduction
        steps describe the shape of a request without a working exploit, a credential, or a copy-paste attack. Only
        systems you are authorized to test should ever be tested. This portfolio does not include instructions for
        attacking real sites.
      </p>
      <h2 className="mt-6 text-xl font-semibold">Credits</h2>
      <p className="mt-2 text-sm">
        CVSS 4.0 scoring is a port of the FIRST reference calculator (BSD-2-Clause), including the macrovector lookup
        table. CVSS 3.1 is an independent implementation of the published specification. Qualitative bands match the
        FIRST scale.
      </p>
      <p className="mt-2 text-sm">
        Built by Zigh Ghaykub as a portfolio demonstration. Classification: FICTIONAL – PORTFOLIO DEMONSTRATION.
      </p>
      <div className="mt-6">
        <ResetDemoButton />
      </div>
    </article>
  );
}
