const SCORE_V1_NAMESPACE = /^FACT:DECISION_SCORE_V1(?:_|=|$)/;
const SCORE_V1_FACT = /^FACT:DECISION_SCORE_V1_(WAVE1_2|WAVE3|OFFPATH_GRAPH)=(0|[1-9][0-9]?|100)$/;

type DecisionScoreWave = "WAVE1_2" | "WAVE3" | "OFFPATH_GRAPH";

export type ShadowAlertDecisionScore = {
  kind: "DECISION_SCORE_V1";
  value: number;
  by_wave: Partial<Record<DecisionScoreWave, number>>;
};

export function readShadowAlertDecisionScore(reasons: unknown): ShadowAlertDecisionScore | null {
  if (!Array.isArray(reasons)) return null;

  const byWave: ShadowAlertDecisionScore["by_wave"] = {};
  for (const reason of reasons) {
    if (typeof reason !== "string") return null;
    if (!SCORE_V1_NAMESPACE.test(reason.trimStart())) continue;

    const fact = SCORE_V1_FACT.exec(reason);
    if (!fact) return null;
    const wave = fact[1] as DecisionScoreWave;
    const score = Number(fact[2]);
    const previous = byWave[wave];
    if (previous !== undefined && previous !== score) return null;
    byWave[wave] = score;
  }

  const scores = Object.values(byWave);
  return scores.length > 0
    ? { kind: "DECISION_SCORE_V1", value: Math.max(...scores), by_wave: byWave }
    : null;
}
