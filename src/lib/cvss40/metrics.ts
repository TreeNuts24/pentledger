export const CVSS40_BASE = ["AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"] as const;
export const CVSS40_THREAT = ["E"] as const;
export const CVSS40_ENV = [
  "CR",
  "IR",
  "AR",
  "MAV",
  "MAC",
  "MAT",
  "MPR",
  "MUI",
  "MVC",
  "MVI",
  "MVA",
  "MSC",
  "MSI",
  "MSA",
] as const;
export const CVSS40_SUPPLEMENTAL = ["S", "AU", "R", "V", "RE", "U"] as const;
export const CVSS40_ORDER = [...CVSS40_BASE, ...CVSS40_THREAT, ...CVSS40_ENV, ...CVSS40_SUPPLEMENTAL] as const;

export type Cvss40Metric = (typeof CVSS40_ORDER)[number];
export type Cvss40Vector = Record<Cvss40Metric, string>;

export interface MetricValue {
  id: string;
  label: string;
  help: string;
}

export interface MetricDef {
  id: Cvss40Metric;
  name: string;
  group: "Base" | "Threat" | "Environmental" | "Supplemental";
  help: string;
  values: MetricValue[];
}

const x = { id: "X", label: "Not Defined", help: "No extra information. Scoring uses the neutral default." };

export const CVSS40_METRICS: MetricDef[] = [
  {
    id: "AV",
    name: "Attack Vector",
    group: "Base",
    help: "How remote the attacker can be.",
    values: [
      { id: "N", label: "Network", help: "The vulnerable system is reachable across a network." },
      { id: "A", label: "Adjacent", help: "The attacker must share a local network segment." },
      { id: "L", label: "Local", help: "The attacker needs a local login or a local foothold." },
      { id: "P", label: "Physical", help: "The attacker needs physical access." },
    ],
  },
  {
    id: "AC",
    name: "Attack Complexity",
    group: "Base",
    help: "Whether evasion or special conditions are required to exploit the weakness.",
    values: [
      { id: "L", label: "Low", help: "No specialized evasion or precondition." },
      { id: "H", label: "High", help: "The attacker must bypass protections or meet a precondition." },
    ],
  },
  {
    id: "AT",
    name: "Attack Requirements",
    group: "Base",
    help: "Whether the system must already be in a particular state.",
    values: [
      { id: "N", label: "None", help: "The attack works against the system as deployed." },
      { id: "P", label: "Present", help: "A specific deployment or configuration condition must already exist." },
    ],
  },
  {
    id: "PR",
    name: "Privileges Required",
    group: "Base",
    help: "The privileges the attacker must hold before the attack.",
    values: [
      { id: "N", label: "None", help: "No privileges." },
      { id: "L", label: "Low", help: "Basic user privileges." },
      { id: "H", label: "High", help: "Administrative privileges." },
    ],
  },
  {
    id: "UI",
    name: "User Interaction",
    group: "Base",
    help: "Whether another person has to act, and how aware they are.",
    values: [
      { id: "N", label: "None", help: "No other person is involved." },
      { id: "P", label: "Passive", help: "Someone acts, but not as a conscious decision to help the attack." },
      { id: "A", label: "Active", help: "Someone must knowingly take an action that enables the attack." },
    ],
  },
  {
    id: "VC",
    name: "Vulnerable System Confidentiality",
    group: "Base",
    help: "Confidentiality impact on the vulnerable system itself.",
    values: [
      { id: "H", label: "High", help: "Total, or very serious, disclosure on the vulnerable system." },
      { id: "L", label: "Low", help: "Limited disclosure on the vulnerable system." },
      { id: "N", label: "None", help: "No confidentiality impact on the vulnerable system." },
    ],
  },
  {
    id: "VI",
    name: "Vulnerable System Integrity",
    group: "Base",
    help: "Integrity impact on the vulnerable system itself.",
    values: [
      { id: "H", label: "High", help: "The attacker can seriously change the vulnerable system." },
      { id: "L", label: "Low", help: "Limited modification of the vulnerable system." },
      { id: "N", label: "None", help: "No integrity impact on the vulnerable system." },
    ],
  },
  {
    id: "VA",
    name: "Vulnerable System Availability",
    group: "Base",
    help: "Availability impact on the vulnerable system itself.",
    values: [
      { id: "H", label: "High", help: "The vulnerable system can be taken down." },
      { id: "L", label: "Low", help: "Performance is reduced." },
      { id: "N", label: "None", help: "No availability impact on the vulnerable system." },
    ],
  },
  {
    id: "SC",
    name: "Subsequent System Confidentiality",
    group: "Base",
    help: "Confidentiality impact on systems beyond the vulnerable one.",
    values: [
      { id: "H", label: "High", help: "Serious disclosure on a subsequent system." },
      { id: "L", label: "Low", help: "Limited disclosure on a subsequent system." },
      { id: "N", label: "None", help: "No subsequent confidentiality impact." },
    ],
  },
  {
    id: "SI",
    name: "Subsequent System Integrity",
    group: "Base",
    help: "Integrity impact on systems beyond the vulnerable one.",
    values: [
      { id: "H", label: "High", help: "Serious modification of a subsequent system." },
      { id: "L", label: "Low", help: "Limited modification of a subsequent system." },
      { id: "N", label: "None", help: "No subsequent integrity impact." },
    ],
  },
  {
    id: "SA",
    name: "Subsequent System Availability",
    group: "Base",
    help: "Availability impact on systems beyond the vulnerable one.",
    values: [
      { id: "H", label: "High", help: "A subsequent system can be taken down." },
      { id: "L", label: "Low", help: "A subsequent system is degraded." },
      { id: "N", label: "None", help: "No subsequent availability impact." },
    ],
  },
  {
    id: "E",
    name: "Exploit Maturity",
    group: "Threat",
    help: "How mature publicly known exploitation is. Not Defined assumes Attacked.",
    values: [
      x,
      { id: "A", label: "Attacked", help: "Attackers are exploiting this in the wild." },
      { id: "P", label: "POC", help: "A public proof of concept exists." },
      { id: "U", label: "Unreported", help: "No public proof of concept is known." },
    ],
  },
  {
    id: "CR",
    name: "Confidentiality Requirement",
    group: "Environmental",
    help: "How much this organization cares about confidentiality. Not Defined assumes High.",
    values: [
      x,
      { id: "H", label: "High", help: "Confidentiality is critical here." },
      { id: "M", label: "Medium", help: "Typical importance." },
      { id: "L", label: "Low", help: "Limited business effect." },
    ],
  },
  {
    id: "IR",
    name: "Integrity Requirement",
    group: "Environmental",
    help: "How much this organization cares about integrity. Not Defined assumes High.",
    values: [
      x,
      { id: "H", label: "High", help: "Integrity is critical here." },
      { id: "M", label: "Medium", help: "Typical importance." },
      { id: "L", label: "Low", help: "Limited business effect." },
    ],
  },
  {
    id: "AR",
    name: "Availability Requirement",
    group: "Environmental",
    help: "How much this organization cares about availability. Not Defined assumes High.",
    values: [
      x,
      { id: "H", label: "High", help: "Availability is critical here." },
      { id: "M", label: "Medium", help: "Typical importance." },
      { id: "L", label: "Low", help: "Limited business effect." },
    ],
  },
  metricMod("MAV", "Modified Attack Vector", ["N", "A", "L", "P"], ["Network", "Adjacent", "Local", "Physical"]),
  metricMod("MAC", "Modified Attack Complexity", ["L", "H"], ["Low", "High"]),
  metricMod("MAT", "Modified Attack Requirements", ["N", "P"], ["None", "Present"]),
  metricMod("MPR", "Modified Privileges Required", ["N", "L", "H"], ["None", "Low", "High"]),
  metricMod("MUI", "Modified User Interaction", ["N", "P", "A"], ["None", "Passive", "Active"]),
  metricMod("MVC", "Modified Vulnerable Confidentiality", ["H", "L", "N"], ["High", "Low", "None"]),
  metricMod("MVI", "Modified Vulnerable Integrity", ["H", "L", "N"], ["High", "Low", "None"]),
  metricMod("MVA", "Modified Vulnerable Availability", ["H", "L", "N"], ["High", "Low", "None"]),
  metricMod("MSC", "Modified Subsequent Confidentiality", ["H", "L", "N"], ["High", "Low", "None"]),
  {
    id: "MSI",
    name: "Modified Subsequent Integrity",
    group: "Environmental",
    help: "Overrides subsequent integrity. Safety means a human-safety consequence.",
    values: [
      x,
      { id: "S", label: "Safety", help: "The impact can cause physical harm." },
      { id: "H", label: "High", help: "Serious subsequent integrity impact." },
      { id: "L", label: "Low", help: "Limited subsequent integrity impact." },
      { id: "N", label: "None", help: "No subsequent integrity impact." },
    ],
  },
  {
    id: "MSA",
    name: "Modified Subsequent Availability",
    group: "Environmental",
    help: "Overrides subsequent availability. Safety means a human-safety consequence.",
    values: [
      x,
      { id: "S", label: "Safety", help: "The impact can cause physical harm." },
      { id: "H", label: "High", help: "Serious subsequent availability impact." },
      { id: "L", label: "Low", help: "Limited subsequent availability impact." },
      { id: "N", label: "None", help: "No subsequent availability impact." },
    ],
  },
  {
    id: "S",
    name: "Safety",
    group: "Supplemental",
    help: "Supplemental only. Does not change the numeric score.",
    values: [
      x,
      { id: "N", label: "Negligible", help: "No meaningful safety impact." },
      { id: "P", label: "Present", help: "A safety consequence is present." },
    ],
  },
  {
    id: "AU",
    name: "Automatable",
    group: "Supplemental",
    help: "Supplemental only. Whether the attack steps can be automated.",
    values: [
      x,
      { id: "N", label: "No", help: "Automation is not practical." },
      { id: "Y", label: "Yes", help: "An attacker can automate the steps." },
    ],
  },
  {
    id: "R",
    name: "Recovery",
    group: "Supplemental",
    help: "Supplemental only. How the system gets back to a working state.",
    values: [
      x,
      { id: "A", label: "Automatic", help: "The system recovers by itself." },
      { id: "U", label: "User", help: "A person must restore service." },
      { id: "I", label: "Irrecoverable", help: "Recovery is not practical." },
    ],
  },
  {
    id: "V",
    name: "Value Density",
    group: "Supplemental",
    help: "Supplemental only. How many resources one attack can reach.",
    values: [
      x,
      { id: "D", label: "Diffuse", help: "Each system holds a limited set of resources." },
      { id: "C", label: "Concentrated", help: "One system concentrates many resources." },
    ],
  },
  {
    id: "RE",
    name: "Vulnerability Response Effort",
    group: "Supplemental",
    help: "Supplemental only. How hard it is for the producer to fix.",
    values: [
      x,
      { id: "L", label: "Low", help: "A straightforward fix." },
      { id: "M", label: "Moderate", help: "A moderate engineering effort." },
      { id: "H", label: "High", help: "A difficult or disruptive fix." },
    ],
  },
  {
    id: "U",
    name: "Provider Urgency",
    group: "Supplemental",
    help: "Supplemental only. The provider's own urgency rating. Does not change the number.",
    values: [
      x,
      { id: "Clear", label: "Clear", help: "The provider rates urgency as Clear." },
      { id: "Green", label: "Green", help: "The provider rates urgency as Green." },
      { id: "Amber", label: "Amber", help: "The provider rates urgency as Amber." },
      { id: "Red", label: "Red", help: "The provider rates urgency as Red." },
    ],
  },
];

function metricMod(id: Cvss40Metric, name: string, ids: string[], labels: string[]): MetricDef {
  return {
    id,
    name,
    group: "Environmental",
    help: `Overrides the matching base metric for this environment. Not Defined keeps the base value.`,
    values: [
      x,
      ...ids.map((valueId, index) => ({
        id: valueId,
        label: labels[index] ?? valueId,
        help: `${labels[index] ?? valueId} in this environment.`,
      })),
    ],
  };
}

export const CVSS40_VALUE_SET: Record<Cvss40Metric, readonly string[]> = Object.fromEntries(
  CVSS40_METRICS.map((metric) => [metric.id, metric.values.map((value) => value.id)]),
) as unknown as Record<Cvss40Metric, readonly string[]>;

export function emptyCvss40(): Cvss40Vector {
  const vector = {} as Cvss40Vector;
  for (const metric of CVSS40_ORDER) {
    vector[metric] = (CVSS40_BASE as readonly string[]).includes(metric) ? "" : "X";
  }
  return vector;
}

export function isBase40Complete(vector: Cvss40Vector): boolean {
  return CVSS40_BASE.every((metric) => vector[metric] !== "");
}

export type Nomenclature = "CVSS-B" | "CVSS-BT" | "CVSS-BE" | "CVSS-BTE";

export function nomenclatureOf(vector: Cvss40Vector): Nomenclature {
  const threat = vector.E !== "X" && vector.E !== "";
  const env = CVSS40_ENV.some((metric) => vector[metric] !== "X" && vector[metric] !== "");
  if (threat && env) return "CVSS-BTE";
  if (threat) return "CVSS-BT";
  if (env) return "CVSS-BE";
  return "CVSS-B";
}
