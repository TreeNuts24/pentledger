// Scoring follows the FIRST / Red Hat CVSS v4.0 reference calculator
// (cvss_score.js), BSD-2-Clause. Copyright FIRST, Red Hat, and contributors.
// https://github.com/FIRSTdotorg/cvss-v4-calculator

import { severityFromScore, type Severity } from "../severity";
import { cvssLookup } from "./lookup";
import { isBase40Complete, nomenclatureOf, type Cvss40Vector, type Nomenclature } from "./metrics";
import { maxComposed, maxSeverity } from "./tables";

const AV_LEVELS: Record<string, number> = { N: 0.0, A: 0.1, L: 0.2, P: 0.3 };
const PR_LEVELS: Record<string, number> = { N: 0.0, L: 0.1, H: 0.2 };
const UI_LEVELS: Record<string, number> = { N: 0.0, P: 0.1, A: 0.2 };
const AC_LEVELS: Record<string, number> = { L: 0.0, H: 0.1 };
const AT_LEVELS: Record<string, number> = { N: 0.0, P: 0.1 };
const VC_LEVELS: Record<string, number> = { H: 0.0, L: 0.1, N: 0.2 };
const VI_LEVELS: Record<string, number> = { H: 0.0, L: 0.1, N: 0.2 };
const VA_LEVELS: Record<string, number> = { H: 0.0, L: 0.1, N: 0.2 };
const SC_LEVELS: Record<string, number> = { H: 0.1, L: 0.2, N: 0.3 };
const SI_LEVELS: Record<string, number> = { S: 0.0, H: 0.1, L: 0.2, N: 0.3 };
const SA_LEVELS: Record<string, number> = { S: 0.0, H: 0.1, L: 0.2, N: 0.3 };
const CR_LEVELS: Record<string, number> = { H: 0.0, M: 0.1, L: 0.2 };
const IR_LEVELS: Record<string, number> = { H: 0.0, M: 0.1, L: 0.2 };
const AR_LEVELS: Record<string, number> = { H: 0.0, M: 0.1, L: 0.2 };

type Selected = Record<string, string>;

function lookupScore(key: string): number {
  const value = cvssLookup[key];
  return value === undefined ? Number.NaN : value;
}

/** Effective metric value, including the reference calculator's X defaults. */
export function effective(selected: Selected, metric: string): string {
  const selectedValue = selected[metric] ?? "X";
  if (metric === "E" && selectedValue === "X") return "A";
  if ((metric === "CR" || metric === "IR" || metric === "AR") && selectedValue === "X") return "H";
  const modifiedKey = `M${metric}`;
  if (Object.prototype.hasOwnProperty.call(selected, modifiedKey)) {
    const modified = selected[modifiedKey] ?? "X";
    if (modified !== "X") return modified;
  }
  return selectedValue;
}

export function macroVector(selected: Selected): string {
  const av = effective(selected, "AV");
  const pr = effective(selected, "PR");
  const ui = effective(selected, "UI");
  let eq1: string;
  if (av === "N" && pr === "N" && ui === "N") eq1 = "0";
  else if ((av === "N" || pr === "N" || ui === "N") && av !== "P") eq1 = "1";
  else eq1 = "2";

  const ac = effective(selected, "AC");
  const at = effective(selected, "AT");
  const eq2 = ac === "L" && at === "N" ? "0" : "1";

  const vc = effective(selected, "VC");
  const vi = effective(selected, "VI");
  const va = effective(selected, "VA");
  let eq3: string;
  if (vc === "H" && vi === "H") eq3 = "0";
  else if (vc === "H" || vi === "H" || va === "H") eq3 = "1";
  else eq3 = "2";

  const msi = effective(selected, "MSI");
  const msa = effective(selected, "MSA");
  const sc = effective(selected, "SC");
  const si = effective(selected, "SI");
  const sa = effective(selected, "SA");
  let eq4: string;
  if (msi === "S" || msa === "S") eq4 = "0";
  else if (sc === "H" || si === "H" || sa === "H") eq4 = "1";
  else eq4 = "2";

  const e = effective(selected, "E");
  const eq5 = e === "A" ? "0" : e === "P" ? "1" : "2";

  const cr = effective(selected, "CR");
  const ir = effective(selected, "IR");
  const ar = effective(selected, "AR");
  const eq6 = (cr === "H" && vc === "H") || (ir === "H" && vi === "H") || (ar === "H" && va === "H") ? "0" : "1";

  return eq1 + eq2 + eq3 + eq4 + eq5 + eq6;
}

function extractValue(metric: string, str: string): string {
  const extracted = str.slice(str.indexOf(metric) + metric.length + 1);
  const slash = extracted.indexOf("/");
  return slash > 0 ? extracted.slice(0, slash) : extracted;
}

function getEqMaxes(macro: string, eq: number): readonly string[] | Record<string, readonly string[]> {
  if (eq === 1) return maxComposed.eq1[macro[0] as "0" | "1" | "2"];
  if (eq === 2) return maxComposed.eq2[macro[1] as "0" | "1"];
  if (eq === 3) return maxComposed.eq3[macro[2] as "0" | "1" | "2"];
  if (eq === 4) return maxComposed.eq4[macro[3] as "0" | "1" | "2"];
  return maxComposed.eq5[macro[4] as "0" | "1" | "2"];
}

export interface Cvss40Score {
  score: number;
  severity: Severity;
  nomenclature: Nomenclature;
  macroVector: string;
}

export function scoreCvss40(vector: Cvss40Vector): Cvss40Score | null {
  if (!isBase40Complete(vector)) return null;
  const selected: Selected = { ...vector };
  const macro = macroVector(selected);
  const nomenclature = nomenclatureOf(vector);

  const noImpact = ["VC", "VI", "VA", "SC", "SI", "SA"].every((metric) => effective(selected, metric) === "N");
  if (noImpact) return { score: 0, severity: severityFromScore(0), nomenclature, macroVector: macro };

  const value = lookupScore(macro);
  if (Number.isNaN(value)) return null;

  const eq1 = Number(macro[0]);
  const eq2 = Number(macro[1]);
  const eq3 = Number(macro[2]);
  const eq4 = Number(macro[3]);
  const eq5 = Number(macro[4]);
  const eq6 = Number(macro[5]);

  const eq1Next = `${eq1 + 1}${eq2}${eq3}${eq4}${eq5}${eq6}`;
  const eq2Next = `${eq1}${eq2 + 1}${eq3}${eq4}${eq5}${eq6}`;
  let eq3eq6Next = "";
  let eq3eq6Left = "";
  let eq3eq6Right = "";
  if (eq3 === 1 && eq6 === 1) eq3eq6Next = `${eq1}${eq2}${eq3 + 1}${eq4}${eq5}${eq6}`;
  else if (eq3 === 0 && eq6 === 1) eq3eq6Next = `${eq1}${eq2}${eq3 + 1}${eq4}${eq5}${eq6}`;
  else if (eq3 === 1 && eq6 === 0) eq3eq6Next = `${eq1}${eq2}${eq3}${eq4}${eq5}${eq6 + 1}`;
  else if (eq3 === 0 && eq6 === 0) {
    eq3eq6Left = `${eq1}${eq2}${eq3}${eq4}${eq5}${eq6 + 1}`;
    eq3eq6Right = `${eq1}${eq2}${eq3 + 1}${eq4}${eq5}${eq6}`;
  } else eq3eq6Next = `${eq1}${eq2}${eq3 + 1}${eq4}${eq5}${eq6 + 1}`;

  const eq4Next = `${eq1}${eq2}${eq3}${eq4 + 1}${eq5}${eq6}`;
  const eq5Next = `${eq1}${eq2}${eq3}${eq4}${eq5 + 1}${eq6}`;

  const scoreEq1 = lookupScore(eq1Next);
  const scoreEq2 = lookupScore(eq2Next);
  let scoreEq3 = lookupScore(eq3eq6Next);
  if (eq3 === 0 && eq6 === 0) {
    const left = lookupScore(eq3eq6Left);
    const right = lookupScore(eq3eq6Right);
    scoreEq3 = left > right ? left : right;
  }
  const scoreEq4 = lookupScore(eq4Next);
  const scoreEq5 = lookupScore(eq5Next);

  const eq1Maxes = getEqMaxes(macro, 1) as readonly string[];
  const eq2Maxes = getEqMaxes(macro, 2) as readonly string[];
  const eq3Map = getEqMaxes(macro, 3) as Record<string, readonly string[]>;
  const eq3Eq6Maxes = eq3Map[macro[5] ?? ""] ?? [];
  const eq4Maxes = getEqMaxes(macro, 4) as readonly string[];
  const eq5Maxes = getEqMaxes(macro, 5) as readonly string[];

  const maxVectors: string[] = [];
  for (const a of eq1Maxes) {
    for (const b of eq2Maxes) {
      for (const c of eq3Eq6Maxes) {
        for (const d of eq4Maxes) {
          for (const e of eq5Maxes) maxVectors.push(a + b + c + d + e);
        }
      }
    }
  }

  let dAV = 0;
  let dPR = 0;
  let dUI = 0;
  let dAC = 0;
  let dAT = 0;
  let dVC = 0;
  let dVI = 0;
  let dAvail = 0;
  let dSC = 0;
  let dSI = 0;
  let dSA = 0;
  let dCR = 0;
  let dIR = 0;
  let dAR = 0;

  for (const maxVector of maxVectors) {
    dAV = (AV_LEVELS[effective(selected, "AV")] ?? 0) - (AV_LEVELS[extractValue("AV", maxVector)] ?? 0);
    dPR = (PR_LEVELS[effective(selected, "PR")] ?? 0) - (PR_LEVELS[extractValue("PR", maxVector)] ?? 0);
    dUI = (UI_LEVELS[effective(selected, "UI")] ?? 0) - (UI_LEVELS[extractValue("UI", maxVector)] ?? 0);
    dAC = (AC_LEVELS[effective(selected, "AC")] ?? 0) - (AC_LEVELS[extractValue("AC", maxVector)] ?? 0);
    dAT = (AT_LEVELS[effective(selected, "AT")] ?? 0) - (AT_LEVELS[extractValue("AT", maxVector)] ?? 0);
    dVC = (VC_LEVELS[effective(selected, "VC")] ?? 0) - (VC_LEVELS[extractValue("VC", maxVector)] ?? 0);
    dVI = (VI_LEVELS[effective(selected, "VI")] ?? 0) - (VI_LEVELS[extractValue("VI", maxVector)] ?? 0);
    dAvail = (VA_LEVELS[effective(selected, "VA")] ?? 0) - (VA_LEVELS[extractValue("VA", maxVector)] ?? 0);
    dSC = (SC_LEVELS[effective(selected, "SC")] ?? 0) - (SC_LEVELS[extractValue("SC", maxVector)] ?? 0);
    dSI = (SI_LEVELS[effective(selected, "SI")] ?? 0) - (SI_LEVELS[extractValue("SI", maxVector)] ?? 0);
    dSA = (SA_LEVELS[effective(selected, "SA")] ?? 0) - (SA_LEVELS[extractValue("SA", maxVector)] ?? 0);
    dCR = (CR_LEVELS[effective(selected, "CR")] ?? 0) - (CR_LEVELS[extractValue("CR", maxVector)] ?? 0);
    dIR = (IR_LEVELS[effective(selected, "IR")] ?? 0) - (IR_LEVELS[extractValue("IR", maxVector)] ?? 0);
    dAR = (AR_LEVELS[effective(selected, "AR")] ?? 0) - (AR_LEVELS[extractValue("AR", maxVector)] ?? 0);
    if ([dAV, dPR, dUI, dAC, dAT, dVC, dVI, dAvail, dSC, dSI, dSA, dCR, dIR, dAR].some((item) => item < 0)) continue;
    break;
  }

  const dist1 = dAV + dPR + dUI;
  const dist2 = dAC + dAT;
  const dist36 = dVC + dVI + dAvail + dCR + dIR + dAR;
  const dist4 = dSC + dSI + dSA;
  const step = 0.1;
  const available1 = value - scoreEq1;
  const available2 = value - scoreEq2;
  const available36 = value - scoreEq3;
  const available4 = value - scoreEq4;
  const available5 = value - scoreEq5;

  const max1 = (maxSeverity.eq1[String(eq1) as "0" | "1" | "2"] ?? 0) * step;
  const max2 = (maxSeverity.eq2[String(eq2) as "0" | "1"] ?? 0) * step;
  const eq3Key = String(eq3) as "0" | "1" | "2";
  const eq6Key = String(eq6) as "0" | "1";
  const eq3Row = maxSeverity.eq3eq6[eq3Key] as Record<string, number>;
  const max36 = (eq3Row[eq6Key] ?? 0) * step;
  const max4 = (maxSeverity.eq4[String(eq4) as "0" | "1" | "2"] ?? 0) * step;

  let nExisting = 0;
  let normalized = 0;
  const add = (available: number, distance: number, depth: number, useDistance: boolean) => {
    if (Number.isNaN(available)) return;
    nExisting += 1;
    const percent = useDistance && depth !== 0 ? distance / depth : 0;
    normalized += available * percent;
  };
  add(available1, dist1, max1, true);
  add(available2, dist2, max2, true);
  add(available36, dist36, max36, true);
  add(available4, dist4, max4, true);
  add(available5, 0, 1, false);

  const mean = nExisting === 0 ? 0 : normalized / nExisting;
  let score = value - mean;
  if (score < 0) score = 0;
  if (score > 10) score = 10;
  score = Math.round(score * 10) / 10;
  return { score, severity: severityFromScore(score), nomenclature, macroVector: macro };
}

export function explainCvss40(vector: Cvss40Vector): string {
  if (!isBase40Complete(vector)) return "Set every base metric to see why this score comes out the way it does.";
  const remote =
    vector.AV === "N"
      ? "The vulnerable system is reachable over a network."
      : "The attacker needs closer access than the open internet.";
  const impact = (["VC", "VI", "VA"] as const).some((metric) => vector[metric] === "H")
    ? "At least one impact on the vulnerable system is High."
    : "Impact on the vulnerable system is limited.";
  return `${remote} ${impact} CVSS 4.0 then looks up a macrovector and adjusts it for how far this vector sits from the highest-severity case in that group.`;
}
