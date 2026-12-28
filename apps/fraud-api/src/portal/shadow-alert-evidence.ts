import { readShadowAlertDecisionScore } from "./shadow-alert-score";

const EVIDENCE_V1_NAMESPACE = /^FACT:DECISION_EVIDENCE_V1(?:_|=|\s|$)/;
const EVIDENCE_V1_KEY = /^FACT:DECISION_EVIDENCE_V1_(WAVE1_2|WAVE3|OFFPATH_GRAPH)=/;
const MAX_PAYLOAD_BYTES = 8192;
const FAMILIES = [
  "VELOCITY", "AMOUNT", "RECIPIENT_PATTERN", "FLOW", "TIMING", "HISTORY_BASELINE",
  "TRANSFER_GRAPH", "EXTERNAL_INTELLIGENCE", "DEVICE_AUTH", "INQUIRY_ACTIVITY", "IDENTITY_INTEGRITY", "UNKNOWN",
] as const;
const MODEL_NAMES = ["graph", "iforest", "supervised"] as const;
const MODEL_STATES = ["LOADED", "LOADED_UNVERIFIED", "UNAVAILABLE", "NOT_APPLICABLE"] as const;
const READINESS = ["READY", "PARTIAL", "UNAVAILABLE"] as const;
const SHA256 = /^[0-9a-f]{64}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const VERSION = /^[A-Za-z0-9_.:+-]{1,96}$/;
const RULE_ID = /^[A-Z][0-9]{3}$/;
const CODE = /^[A-Z][A-Z0-9_]{0,63}$/;
const ENGINE = "lmps-shadow-rules-41-v1";

type EvidenceWave = "WAVE1_2" | "WAVE3" | "OFFPATH_GRAPH";
type EvidenceKind = "TRANSFER" | "INQUIRY" | "OFFPATH_GRAPH";
export type EvidenceFamily = typeof FAMILIES[number];
type RuleReadiness = typeof READINESS[number];
type DataReadiness = Exclude<RuleReadiness, "READY">;

type RuleEvidence = {
  id: string;
  families: EvidenceFamily[];
  readiness: RuleReadiness;
  gaps: string[];
};

type ModelEvidence = {
  name: typeof MODEL_NAMES[number];
  state: typeof MODEL_STATES[number];
  version: string;
  digest: string;
};

type Provenance = {
  configuration: string;
  policyId: string;
  policyVersion: string;
  wave2Sha256: string;
  wave3Sha256: string;
  engineVersion: typeof ENGINE;
  models: ModelEvidence[];
};

type WaveEvidence = {
  contract: "lmps-alert-evidence-v1";
  wave: EvidenceWave;
  kind: EvidenceKind;
  dataReadiness: DataReadiness;
  fraudStatus: "UNCONFIRMED";
  historyCoverage: "UNVERIFIED";
  freshness: "UNVERIFIED";
  observedWindowSeconds: number | null;
  families: EvidenceFamily[];
  rules: RuleEvidence[];
  limitations: string[];
  provenance: Provenance;
};

export type ShadowAlertDecisionEvidence = {
  kind: "DECISION_EVIDENCE_V1";
  data_readiness: DataReadiness;
  fraud_status: "UNCONFIRMED";
  families: EvidenceFamily[];
  limitations: string[];
  by_wave: Partial<Record<EvidenceWave, WaveEvidence>>;
};

function exactKeys(value: unknown, keys: readonly string[]): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    && Object.keys(value).length === keys.length && keys.every((key) => Object.hasOwn(value, key));
}

function isOneOf<T extends string>(value: unknown, options: readonly T[]): value is T {
  return typeof value === "string" && options.some((option) => option === value);
}

function matches(value: unknown, pattern: RegExp): value is string {
  return typeof value === "string" && pattern.test(value);
}

function isFamily(value: unknown): value is EvidenceFamily {
  return isOneOf(value, FAMILIES);
}

function isCode(value: unknown): value is string {
  return matches(value, CODE);
}

function sortedUnique<T extends string>(
  value: unknown, max: number, isItem: (item: unknown) => item is T,
): value is T[] {
  return Array.isArray(value) && value.length <= max
    && value.every((item, index) => isItem(item) && (index === 0 || value[index - 1] < item));
}

function isRule(value: unknown): value is RuleEvidence {
  if (!exactKeys(value, ["id", "families", "readiness", "gaps"]) || !matches(value.id, RULE_ID)
      || !sortedUnique(value.families, FAMILIES.length, isFamily) || value.families.length === 0
      || !isOneOf(value.readiness, READINESS) || !sortedUnique(value.gaps, 16, isCode)) return false;
  return !value.families.includes("UNKNOWN")
    || (value.families.length === 1 && value.readiness === "UNAVAILABLE" && value.gaps.length > 0);
}

function isModel(value: unknown, name: typeof MODEL_NAMES[number], wave: EvidenceWave): value is ModelEvidence {
  if (!exactKeys(value, ["name", "state", "version", "digest"]) || value.name !== name
      || !isOneOf(value.state, MODEL_STATES) || (wave !== "WAVE1_2" && value.state !== "NOT_APPLICABLE")) return false;
  if (value.state === "LOADED" || value.state === "LOADED_UNVERIFIED") {
    return matches(value.version, VERSION) && matches(value.digest, SHA256);
  }
  return value.version === "" && value.digest === "";
}

function isProvenance(value: unknown, wave: EvidenceWave): value is Provenance {
  if (!exactKeys(value, [
    "configuration", "policyId", "policyVersion", "wave2Sha256", "wave3Sha256", "engineVersion", "models",
  ]) || !matches(value.configuration, SHA256) || !matches(value.policyId, UUID)
      || !matches(value.policyVersion, VERSION) || !matches(value.wave2Sha256, SHA256)
      || !matches(value.wave3Sha256, SHA256) || value.engineVersion !== ENGINE
      || !Array.isArray(value.models)) return false;
  const models = value.models;
  return models.length === MODEL_NAMES.length && MODEL_NAMES.every((name, index) => isModel(models[index], name, wave));
}

function sameBinding(first: Provenance, other: Provenance): boolean {
  return first.configuration === other.configuration && first.policyId === other.policyId
    && first.policyVersion === other.policyVersion && first.wave2Sha256 === other.wave2Sha256
    && first.wave3Sha256 === other.wave3Sha256 && first.engineVersion === other.engineVersion;
}

function validWindow(kind: unknown, wave: EvidenceWave, seconds: unknown): boolean {
  if (wave === "OFFPATH_GRAPH") return kind === "OFFPATH_GRAPH" && seconds === null;
  if (wave === "WAVE3" && kind === "INQUIRY") return seconds === null;
  return kind === "TRANSFER" && (seconds === null
    || (typeof seconds === "number" && Number.isSafeInteger(seconds) && seconds >= 0));
}

function isWaveEvidence(value: unknown, wave: EvidenceWave): value is WaveEvidence {
  if (!exactKeys(value, [
    "contract", "wave", "kind", "dataReadiness", "fraudStatus", "historyCoverage", "freshness",
    "observedWindowSeconds", "families", "rules", "limitations", "provenance",
  ]) || value.contract !== "lmps-alert-evidence-v1" || value.wave !== wave
      || !validWindow(value.kind, wave, value.observedWindowSeconds)
      || (value.dataReadiness !== "PARTIAL" && value.dataReadiness !== "UNAVAILABLE")
      || value.fraudStatus !== "UNCONFIRMED" || value.historyCoverage !== "UNVERIFIED"
      || value.freshness !== "UNVERIFIED" || !isProvenance(value.provenance, wave)
      || !sortedUnique(value.families, FAMILIES.length, isFamily)
      || !sortedUnique(value.limitations, 16, isCode)
      || !value.limitations.includes("FRESHNESS_UNVERIFIED")
      || !value.limitations.includes("HISTORY_COVERAGE_UNVERIFIED")
      || !Array.isArray(value.rules) || value.rules.length > 66 || !value.rules.every(isRule)) return false;

  const rules: RuleEvidence[] = value.rules;
  const families = [...new Set(rules.flatMap((rule) => rule.families))].sort();
  return new Set(rules.map((rule) => rule.id)).size === rules.length
    && families.length === value.families.length
    && value.families.every((family, index) => families[index] === family);
}

function parseWave(raw: string, wave: EvidenceWave): WaveEvidence | null {
  if (Buffer.byteLength(raw, "utf8") > MAX_PAYLOAD_BYTES) return null;
  try {
    const value: unknown = JSON.parse(raw);
    return isWaveEvidence(value, wave) && JSON.stringify(value) === raw ? value : null;
  } catch {
    return null;
  }
}

export function readShadowAlertDecisionEvidence(
  reasons: unknown, matchedRules: unknown,
): ShadowAlertDecisionEvidence | null {
  if (!Array.isArray(reasons) || !Array.isArray(matchedRules)) return null;
  const matched = new Set<string>();
  for (const id of matchedRules) {
    if (!matches(id, RULE_ID)) return null;
    matched.add(id);
  }
  const byWave: ShadowAlertDecisionEvidence["by_wave"] = {};
  const covered = new Set<string>();
  const families = new Set<EvidenceFamily>();
  const limitations = new Set<string>();
  let binding: Provenance | undefined;
  let partial = false;

  for (const reason of reasons) {
    if (typeof reason !== "string") return null;
    if (!EVIDENCE_V1_NAMESPACE.test(reason.trimStart())) continue;
    const key = EVIDENCE_V1_KEY.exec(reason);
    if (!key || reason.length - key[0].length > MAX_PAYLOAD_BYTES) return null;
    const wave = key[1] as EvidenceWave;
    const raw = reason.slice(key[0].length);
    const existing = byWave[wave];
    if (existing) {
      if (JSON.stringify(existing) !== raw) return null;
      continue;
    }
    const payload = parseWave(raw, wave);
    if (!payload || (binding && !sameBinding(binding, payload.provenance))) return null;
    binding = payload.provenance;
    for (const rule of payload.rules) {
      if (!matched.has(rule.id)) return null;
      covered.add(rule.id);
    }
    byWave[wave] = payload;
    payload.families.forEach((family) => families.add(family));
    payload.limitations.forEach((code) => limitations.add(code));
    partial ||= payload.dataReadiness === "PARTIAL";
  }

  if (!binding) return null;
  if (covered.size < matched.size) {
    limitations.add("EVIDENCE_RULE_COVERAGE_MISSING");
    partial = true;
  }
  const scores = readShadowAlertDecisionScore(reasons);
  if (scores && Object.keys(scores.by_wave).some((wave) => !Object.hasOwn(byWave, wave))) {
    limitations.add("EVIDENCE_WAVE_MISSING");
    partial = true;
  }

  return {
    kind: "DECISION_EVIDENCE_V1",
    data_readiness: partial ? "PARTIAL" : "UNAVAILABLE",
    fraud_status: "UNCONFIRMED",
    families: [...families].sort(),
    limitations: [...limitations].sort(),
    by_wave: byWave,
  };
}
