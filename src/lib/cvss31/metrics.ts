export const BASE_METRICS = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"] as const;
export const TEMPORAL_METRICS = ["E", "RL", "RC"] as const;
export const ENV_METRICS = ["CR", "IR", "AR", "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA"] as const;

export const CVSS31_ORDER = [...BASE_METRICS, ...TEMPORAL_METRICS, ...ENV_METRICS] as const;

export type Cvss31Metric = (typeof CVSS31_ORDER)[number];
export type Cvss31Vector = Record<Cvss31Metric, string>;

export interface MetricValue {
  id: string;
  label: string;
  help: string;
}

export interface MetricDef {
  id: Cvss31Metric;
  name: string;
  group: "Base" | "Temporal" | "Environmental";
  help: string;
  values: MetricValue[];
}

const notDefined = {
  id: "X",
  label: "Not Defined",
  help: "No extra information. The calculator treats this as the neutral default.",
};

export const CVSS31_METRICS: MetricDef[] = [
  {
    id: "AV",
    name: "Attack Vector",
    group: "Base",
    help: "How close an attacker must be. Network is reachable remotely; Physical requires hands on the device.",
    values: [
      { id: "N", label: "Network", help: "Exploitable remotely, including across the internet." },
      { id: "A", label: "Adjacent", help: "Limited to a shared network segment such as the same Wi-Fi or VLAN." },
      { id: "L", label: "Local", help: "Needs local access, for example a local account or a console." },
      { id: "P", label: "Physical", help: "Needs physical contact with the system." },
    ],
  },
  {
    id: "AC",
    name: "Attack Complexity",
    group: "Base",
    help: "Whether exploitation needs conditions the attacker cannot fully control.",
    values: [
      { id: "L", label: "Low", help: "A repeatable attack. No special race or extra setup." },
      { id: "H", label: "High", help: "Depends on conditions outside the attacker's control." },
    ],
  },
  {
    id: "PR",
    name: "Privileges Required",
    group: "Base",
    help: "The access an attacker must already have. The numeric weight changes when Scope is Changed.",
    values: [
      { id: "N", label: "None", help: "No authentication or prior privilege." },
      { id: "L", label: "Low", help: "A basic user. Weighted 0.62 if scope is unchanged, 0.68 if changed." },
      { id: "H", label: "High", help: "An administrator. Weighted 0.27 if scope is unchanged, 0.50 if changed." },
    ],
  },
  {
    id: "UI",
    name: "User Interaction",
    group: "Base",
    help: "Whether a person other than the attacker must do something.",
    values: [
      { id: "N", label: "None", help: "The attack succeeds without anyone else participating." },
      { id: "R", label: "Required", help: "Someone must take an action, such as opening a link." },
    ],
  },
  {
    id: "S",
    name: "Scope",
    group: "Base",
    help: "Whether the weakness can affect a component beyond the one that is vulnerable.",
    values: [
      { id: "U", label: "Unchanged", help: "Impact stays inside the vulnerable component." },
      { id: "C", label: "Changed", help: "Impact can cross a trust boundary into another component." },
    ],
  },
  {
    id: "C",
    name: "Confidentiality",
    group: "Base",
    help: "How much sensitive information the attacker can read.",
    values: [
      { id: "N", label: "None", help: "No confidentiality loss." },
      { id: "L", label: "Low", help: "Limited disclosure, or data that is not highly sensitive." },
      { id: "H", label: "High", help: "Total loss of confidentiality in the impacted component." },
    ],
  },
  {
    id: "I",
    name: "Integrity",
    group: "Base",
    help: "How much the attacker can change data or behavior.",
    values: [
      { id: "N", label: "None", help: "No integrity loss." },
      { id: "L", label: "Low", help: "Limited or poorly controlled modification." },
      { id: "H", label: "High", help: "The attacker can modify any or all data in the component." },
    ],
  },
  {
    id: "A",
    name: "Availability",
    group: "Base",
    help: "How badly the attack can interrupt the service.",
    values: [
      { id: "N", label: "None", help: "No availability loss." },
      { id: "L", label: "Low", help: "Reduced performance or short interruptions." },
      { id: "H", label: "High", help: "The component can be taken fully offline." },
    ],
  },
  {
    id: "E",
    name: "Exploit Code Maturity",
    group: "Temporal",
    help: "How reliable publicly available attack code is right now.",
    values: [
      notDefined,
      { id: "U", label: "Unproven", help: "No working exploit is known, or only a theory." },
      {
        id: "P",
        label: "Proof-of-Concept",
        help: "Demonstration code exists but is not reliable for most situations.",
      },
      { id: "F", label: "Functional", help: "Working code exists and works in most cases." },
      { id: "H", label: "High", help: "Reliable, widely usable exploit code exists." },
    ],
  },
  {
    id: "RL",
    name: "Remediation Level",
    group: "Temporal",
    help: "Whether a fix or an official workaround is available.",
    values: [
      notDefined,
      { id: "O", label: "Official Fix", help: "The vendor has shipped a complete fix." },
      { id: "T", label: "Temporary Fix", help: "An official temporary fix or hotfix exists." },
      { id: "W", label: "Workaround", help: "An unofficial workaround reduces exposure." },
      { id: "U", label: "Unavailable", help: "No fix or workaround is available." },
    ],
  },
  {
    id: "RC",
    name: "Report Confidence",
    group: "Temporal",
    help: "How sure we are that the weakness exists and is scored correctly.",
    values: [
      notDefined,
      { id: "U", label: "Unknown", help: "There are conflicting or incomplete reports." },
      { id: "R", label: "Reasonable", help: "The report is plausible but not fully confirmed." },
      { id: "C", label: "Confirmed", help: "The weakness is confirmed by the vendor or by reproduction." },
    ],
  },
  {
    id: "CR",
    name: "Confidentiality Requirement",
    group: "Environmental",
    help: "How important confidentiality is for this specific organization.",
    values: [
      notDefined,
      { id: "L", label: "Low", help: "Confidentiality loss has limited business effect." },
      { id: "M", label: "Medium", help: "Typical importance. Same weight as the base score." },
      { id: "H", label: "High", help: "Confidentiality is critical to this organization." },
    ],
  },
  {
    id: "IR",
    name: "Integrity Requirement",
    group: "Environmental",
    help: "How important integrity is for this specific organization.",
    values: [
      notDefined,
      { id: "L", label: "Low", help: "Integrity loss has limited business effect." },
      { id: "M", label: "Medium", help: "Typical importance." },
      { id: "H", label: "High", help: "Integrity is critical to this organization." },
    ],
  },
  {
    id: "AR",
    name: "Availability Requirement",
    group: "Environmental",
    help: "How important availability is for this specific organization.",
    values: [
      notDefined,
      { id: "L", label: "Low", help: "Downtime has limited business effect." },
      { id: "M", label: "Medium", help: "Typical importance." },
      { id: "H", label: "High", help: "Availability is critical to this organization." },
    ],
  },
  {
    id: "MAV",
    name: "Modified Attack Vector",
    group: "Environmental",
    help: "Overrides Attack Vector for this environment. Not Defined keeps the base value.",
    values: [
      notDefined,
      { id: "N", label: "Network", help: "In this environment the attack is remote." },
      { id: "A", label: "Adjacent", help: "In this environment the attacker must be adjacent." },
      { id: "L", label: "Local", help: "In this environment the attacker needs local access." },
      { id: "P", label: "Physical", help: "In this environment the attacker needs physical access." },
    ],
  },
  {
    id: "MAC",
    name: "Modified Attack Complexity",
    group: "Environmental",
    help: "Overrides Attack Complexity for this environment.",
    values: [
      notDefined,
      { id: "L", label: "Low", help: "In this environment the attack is straightforward." },
      { id: "H", label: "High", help: "In this environment the attack is hard to repeat." },
    ],
  },
  {
    id: "MPR",
    name: "Modified Privileges Required",
    group: "Environmental",
    help: "Overrides Privileges Required. Uses Modified Scope when that is set.",
    values: [
      notDefined,
      { id: "N", label: "None", help: "No privileges are required in this environment." },
      { id: "L", label: "Low", help: "Basic privileges are required in this environment." },
      { id: "H", label: "High", help: "Administrative privileges are required in this environment." },
    ],
  },
  {
    id: "MUI",
    name: "Modified User Interaction",
    group: "Environmental",
    help: "Overrides User Interaction for this environment.",
    values: [
      notDefined,
      { id: "N", label: "None", help: "No user interaction in this environment." },
      { id: "R", label: "Required", help: "A user must participate in this environment." },
    ],
  },
  {
    id: "MS",
    name: "Modified Scope",
    group: "Environmental",
    help: "Overrides Scope for this environment.",
    values: [
      notDefined,
      { id: "U", label: "Unchanged", help: "Impact stays in the vulnerable component here." },
      { id: "C", label: "Changed", help: "Impact can cross into another component here." },
    ],
  },
  {
    id: "MC",
    name: "Modified Confidentiality",
    group: "Environmental",
    help: "Overrides the confidentiality impact for this environment.",
    values: [
      notDefined,
      { id: "N", label: "None", help: "No confidentiality impact here." },
      { id: "L", label: "Low", help: "Limited confidentiality impact here." },
      { id: "H", label: "High", help: "Severe confidentiality impact here." },
    ],
  },
  {
    id: "MI",
    name: "Modified Integrity",
    group: "Environmental",
    help: "Overrides the integrity impact for this environment.",
    values: [
      notDefined,
      { id: "N", label: "None", help: "No integrity impact here." },
      { id: "L", label: "Low", help: "Limited integrity impact here." },
      { id: "H", label: "High", help: "Severe integrity impact here." },
    ],
  },
  {
    id: "MA",
    name: "Modified Availability",
    group: "Environmental",
    help: "Overrides the availability impact for this environment.",
    values: [
      notDefined,
      { id: "N", label: "None", help: "No availability impact here." },
      { id: "L", label: "Low", help: "Limited availability impact here." },
      { id: "H", label: "High", help: "Severe availability impact here." },
    ],
  },
];

export const CVSS31_VALUE_SET: Record<Cvss31Metric, readonly string[]> = Object.fromEntries(
  CVSS31_METRICS.map((metric) => [metric.id, metric.values.map((value) => value.id)]),
) as unknown as Record<Cvss31Metric, readonly string[]>;

export function emptyCvss31(): Cvss31Vector {
  const vector = {} as Cvss31Vector;
  for (const metric of CVSS31_ORDER) {
    vector[metric] = BASE_METRICS.includes(metric as (typeof BASE_METRICS)[number]) ? "" : "X";
  }
  return vector;
}

export function isBaseComplete(vector: Cvss31Vector): boolean {
  return BASE_METRICS.every((metric) => vector[metric] !== "");
}
