# Benchmark notes

Pentledger is one original report workbench. These products were the reference set. Their layouts, names, and wording were not copied.

## FIRST CVSS 3.1 calculator and specification

Taken: the vector as the source of truth, two-way sync with the metric grid, base / temporal / environmental groups, the qualitative scale, and the Appendix A roundup. The hash form `#CVSS:3.1/...` is accepted.

Improved: help text stays open from the keyboard and from touch, not hover only. Invalid vectors name the problem and leave the grid in place.

## NVD calculators

Taken: a vector in the URL, a side-by-side breakdown of impact and exploitability, and a reset for each group.

Improved: the same permalink updates the finding when you save environmental metrics back onto it.

## SysReptor

Taken: creating a finding from a small template library, and a print stylesheet so the executive or full report can be saved as PDF without a server renderer.

Improved: the print path is the browser. There is no account.

## PwnDoc

Taken: CVSS 3 and 4 on the same finding, and a retest status that is distinct from the original discovery.

Improved: the 4.0 vector is labelled supplementary so 3.1 stays the number a reader quotes.

## PlexTrac, Dradis, Ghostwriter

Taken from the reporting lifecycle: scope, execute, report, then remediation tracking with an explicit status workflow and charts. Taken from the checklist idea: WSTG categories marked tested or not applicable. Taken from structured findings: title, impact, remediation, asset, and references, with guidance kept short.

Improved: executive and technical views of the same document, a business-impact line on every finding, a retest diff, and shareable filters. No login.

## Sample report structure

The section order follows the usual consulting report (overview, scope, method, ratings, summary, findings, roadmap, appendix) without copying any sample's sentences. The first screen is the executive view so a reader sees residual risk before the long form.
