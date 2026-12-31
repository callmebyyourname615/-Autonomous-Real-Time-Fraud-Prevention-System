package observations

type wave2TransferEvaluator struct {
	wave2    *Wave2Evaluator
	sharp    *AdvancedSharpDetector
	tactical *TacticalEnsembleDetector
}

type wave2TransferInputs struct {
	feedback   *CoreFeedbackState
	signals    *MemberSignalStore
	iforest    *CoreIForestModel
	graph      *CoreGraphRiskModel
	supervised *CoreSupervisedModel
}

type wave2TransferDecision struct {
	decision           Wave1Decision
	behavior           BehavioralAnomalyResult
	baseRuleScore      int
	beforeIForestScore int
	afterIForestScore  int
	iforestScore       int
	supervisedScore    int
}

func (e wave2TransferEvaluator) evaluate(ev Wave2Event, sourceID int64, sourceTime string, recordBaseline bool, inputs wave2TransferInputs) wave2TransferDecision {
	dec := e.wave2.Evaluate(ev, recordBaseline)
	dec = e.wave2.ApplyCoreFeedback(inputs.feedback, ev.Wave1Event, dec)
	dec = e.wave2.ApplyMemberSignals(inputs.signals, ev.Wave1Event, dec)
	baseRuleScore := dec.Score
	dec, behavior := e.wave2.EvaluateBehavioralV2(e.wave2.fpV2, ev.Wave1Event, dec, sourceID, sourceTime)
	beforeIForestScore := dec.Score
	dec, iforestScore := e.wave2.ApplyIForestOverlay(inputs.iforest, ev.Wave1Event, behavior.Snapshot, dec)
	afterIForestScore := dec.Score
	behavior.Snapshot.AnomalyScore = max(behavior.Snapshot.AnomalyScore, iforestScore)
	dec = e.wave2.ApplyGraphRiskOverlay(inputs.graph, ev.Wave1Event, dec)
	dec = e.wave2.EvaluateAdvancedSharp(e.sharp, inputs.iforest, ev.Wave1Event, behavior.Snapshot, dec)
	behavior.Snapshot.RuleScore = baseRuleScore
	fusionIForestScore := iforestScore
	if inputs.iforest == nil {
		fusionIForestScore = -1
	}
	dec, supervisedScore := e.wave2.EvaluateTacticalAndFusion(e.tactical, inputs.supervised, inputs.graph, ev.Wave1Event, behavior.Snapshot, behavior.AnomalyScore, fusionIForestScore, dec)
	behavior.Snapshot.AnomalyScore = max(behavior.Snapshot.AnomalyScore, supervisedScore)
	return wave2TransferDecision{
		decision: dec, behavior: behavior, baseRuleScore: baseRuleScore,
		beforeIForestScore: beforeIForestScore, afterIForestScore: afterIForestScore,
		iforestScore: iforestScore, supervisedScore: supervisedScore,
	}
}
