# Pentledger

Interactive penetration-test report and CVSS workbench for a fictional lab engagement. Tagline: every finding, scored, tracked, and fixed.

The client is Halcyon Freight Co. The target is the ShipTrack customer portal on reserved example names and documentation addresses only. Nothing in the report is a production system, and the evidence is sanitized.

## Scoring

CVSS 3.1 is the primary score. The engine follows the FIRST v3.1 specification, including the Appendix A roundup, scope-dependent privilege weights, and temporal and environmental formulas. A finding shows the environmental score when any environmental metric is set; otherwise it shows the base score. No vector means informational.

CVSS 4.0 is a second calculator. Scoring is a port of the FIRST reference calculator macrovector lookup, used under the BSD-2-Clause license (FIRST, Red Hat, and contributors). Supplemental metrics do not change the 4.0 number. See `src/lib/cvss40/lookup.ts`.

Known-answer tests live in `src/lib/engine.test.ts` and are checked against the published formulas. If a FIRST calculator and this engine ever disagree, trust FIRST and record the difference.

## Ethics and data

All findings are fictional. Reproduction steps describe the shape of a request without a working exploit. Edits stay in this browser under the key `pentledger.v1`. There is no account and no server-side report store.

## Run

```bash
npm run dev
npm run typecheck
npm run lint
npm run test
npm run qa
```

`npm test` runs the workspace checks and the Vitest suite with coverage on the scoring and report libraries.
