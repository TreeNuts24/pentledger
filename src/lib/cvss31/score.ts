import { roundup } from "./roundup";
import { isBaseComplete, type Cvss31Vector } from "./metrics";
import { severityFromScore, type Severity } from "../severity";

const AV = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 } as const;
const AC = { L: 0.77, H: 0.44 } as const;
const UI = { N: 0.85, R: 0.62 } as const;
const CIA = { H: 0.56, L: 0.22, N: 0 } as const;
const E = { X: 1, H: 1, F: 0.97, P: 0.94, U: 0.91 } as const;
const RL = { X: 1, U: 1, W: 0.97, T: 0.96, O: 0.95 } as const;
const RC = { X: 1, C: 1, R: 0.96, U: 0.92 } as const;
const REQ = { X: 1, H: 1.5, M: 1, L: 0.5 } as const;

export function privilegeWeight(level: string, scopeChanged: boolean): number {
  if (level === "N") return 0.85;
  if (level === "L") return scopeChanged ? 0.68 : 0.62;
  if (level === "H") return scopeChanged ? 0.5 : 0.27;
  return Number.NaN;
}

function pick(modified: string, base: string, table: Record<string, number>): number {
  const key = modified !== "" && modified !== "X" ? modified : base;
  return table[key] ?? Number.NaN;
}

function impactOf(iss: number, scopeChanged: boolean): number {
  if (!scopeChanged) return 6.42 * iss;
  return 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15;
}

function modifiedImpactOf(miss: number, scopeChanged: boolean): number {
  if (!scopeChanged) return 6.42 * miss;
  return 7.52 * (miss - 0.029) - 3.25 * (miss * 0.9731 - 0.02) ** 13;
}

export interface Cvss31Score {
  base: number;
  impact: number;
  exploitability: number;
  temporal: number;
  environmental: number;
  modifiedImpact: number;
  modifiedExploitability: number;
  severity: Severity;
  temporalSeverity: Severity;
  environmentalSeverity: Severity;
}

export function scoreCvss31(vector: Cvss31Vector): Cvss31Score | null {
  if (!isBaseComplete(vector)) return null;
  const scopeChanged = vector.S === "C";
  const c = CIA[vector.C as keyof typeof CIA];
  const i = CIA[vector.I as keyof typeof CIA];
  const a = CIA[vector.A as keyof typeof CIA];
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = impactOf(iss, scopeChanged);
  const exploitability =
    8.22 *
    AV[vector.AV as keyof typeof AV] *
    AC[vector.AC as keyof typeof AC] *
    privilegeWeight(vector.PR, scopeChanged) *
    UI[vector.UI as keyof typeof UI];

  let base = 0;
  if (impact > 0) {
    const raw = scopeChanged ? Math.min(1.08 * (impact + exploitability), 10) : Math.min(impact + exploitability, 10);
    base = roundup(raw);
  }
  const temporal = roundup(
    base * E[vector.E as keyof typeof E] * RL[vector.RL as keyof typeof RL] * RC[vector.RC as keyof typeof RC],
  );

  const mc = pick(vector.MC, vector.C, CIA);
  const mi = pick(vector.MI, vector.I, CIA);
  const ma = pick(vector.MA, vector.A, CIA);
  const cr = REQ[vector.CR as keyof typeof REQ];
  const ir = REQ[vector.IR as keyof typeof REQ];
  const ar = REQ[vector.AR as keyof typeof REQ];
  const miss = Math.min(1 - (1 - cr * mc) * (1 - ir * mi) * (1 - ar * ma), 0.915);
  const modifiedScopeChanged = (vector.MS !== "X" ? vector.MS : vector.S) === "C";
  const modifiedImpact = modifiedImpactOf(miss, modifiedScopeChanged);
  const mav = pick(vector.MAV, vector.AV, AV);
  const mac = pick(vector.MAC, vector.AC, AC);
  const mpr = privilegeWeight(vector.MPR !== "X" ? vector.MPR : vector.PR, modifiedScopeChanged);
  const mui = pick(vector.MUI, vector.UI, UI);
  const modifiedExploitability = 8.22 * mav * mac * mpr * mui;

  let environmental = 0;
  if (modifiedImpact > 0) {
    const combined = modifiedScopeChanged
      ? Math.min(1.08 * (modifiedImpact + modifiedExploitability), 10)
      : Math.min(modifiedImpact + modifiedExploitability, 10);
    const e = E[vector.E as keyof typeof E];
    const rl = RL[vector.RL as keyof typeof RL];
    const rc = RC[vector.RC as keyof typeof RC];
    environmental = roundup(roundup(combined) * e * rl * rc);
  }

  return {
    base,
    impact,
    exploitability,
    temporal,
    environmental,
    modifiedImpact,
    modifiedExploitability,
    severity: severityFromScore(base),
    temporalSeverity: severityFromScore(temporal),
    environmentalSeverity: severityFromScore(environmental),
  };
}

const AV_WORD: Record<string, string> = {
  N: "over the network",
  A: "from an adjacent network",
  L: "with local access",
  P: "with physical access",
};
const PR_WORD: Record<string, string> = { N: "no privileges", L: "low privileges", H: "high privileges" };
const UI_WORD: Record<string, string> = { N: "no user interaction", R: "a user must participate" };
const CIA_WORD: Record<string, string> = { N: "none", L: "low", H: "high" };

export function explainCvss31(vector: Cvss31Vector): string {
  if (!isBaseComplete(vector)) return "Set every base metric to see why this score comes out the way it does.";
  const scope =
    vector.S === "C"
      ? "The impact can cross into another component."
      : "The impact stays inside the vulnerable component.";
  return `An attacker can try this ${AV_WORD[vector.AV] ?? "from an unknown position"}, with ${PR_WORD[vector.PR] ?? "unknown privileges"} and ${UI_WORD[vector.UI] ?? "unknown interaction"}. Confidentiality impact is ${CIA_WORD[vector.C]}, integrity is ${CIA_WORD[vector.I]}, and availability is ${CIA_WORD[vector.A]}. ${scope}`;
}

export function hasEnvironmental(vector: Cvss31Vector): boolean {
  return (["CR", "IR", "AR", "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA"] as const).some(
    (metric) => vector[metric] !== "X",
  );
}

export function hasTemporal(vector: Cvss31Vector): boolean {
  return (["E", "RL", "RC"] as const).some((metric) => vector[metric] !== "X");
}
