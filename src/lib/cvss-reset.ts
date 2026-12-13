import { CVSS31_METRICS, CVSS31_ORDER, type Cvss31Vector, serializeCvss31 } from "./cvss31";
import { CVSS40_METRICS, CVSS40_ORDER, type Cvss40Vector, serializeCvss40 } from "./cvss40";

function isUnset(value: string | undefined): boolean {
  return !value || value === "X";
}

export function resetCvss31Group(vector: Cvss31Vector, group: string): Cvss31Vector {
  const next = { ...vector };
  for (const metric of CVSS31_METRICS) {
    if (group !== "all" && metric.group !== group) continue;
    next[metric.id] = metric.group === "Base" ? "" : "X";
  }
  return next;
}

export function serializedCvss31(vector: Cvss31Vector): string {
  if (CVSS31_ORDER.every((metric) => isUnset(vector[metric]))) return "";
  return serializeCvss31(vector);
}

export function resetCvss40Group(vector: Cvss40Vector, group: string): Cvss40Vector {
  const next = { ...vector };
  for (const metric of CVSS40_METRICS) {
    if (group !== "all" && metric.group !== group) continue;
    next[metric.id] = metric.group === "Base" ? "" : "X";
  }
  return next;
}

export function serializedCvss40(vector: Cvss40Vector): string {
  if (CVSS40_ORDER.every((metric) => isUnset(vector[metric]))) return "";
  return serializeCvss40(vector);
}

/** Drop `vector` when the calculator has nothing left to share. */
export function vectorSearch(search: string, vector: string): string {
  const params = new URLSearchParams(search.startsWith("?") ? search.slice(1) : search);
  if (vector) params.set("vector", vector);
  else params.delete("vector");
  const text = params.toString();
  return text ? `?${text}` : "";
}
