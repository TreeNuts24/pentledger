export { cvssLookup } from "./lookup";
export { maxComposed, maxSeverity } from "./tables";
export {
  CVSS40_BASE,
  CVSS40_ORDER,
  CVSS40_METRICS,
  CVSS40_VALUE_SET,
  emptyCvss40,
  isBase40Complete,
  nomenclatureOf,
} from "./metrics";
export type { Cvss40Metric, Cvss40Vector, MetricDef, Nomenclature } from "./metrics";
export { parseCvss40, serializeCvss40 } from "./parse";
export { scoreCvss40, explainCvss40, macroVector, effective } from "./score";
export type { Cvss40Score } from "./score";
