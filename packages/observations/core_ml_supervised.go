package observations

import (
	"compress/gzip"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	CoreSupervisedContract  = "lmps-core-supervised-v1"
	CoreQualityContract     = "lmps-core-quality-v1"
	CoreUncertaintyContract = "lmps-uncertainty-queue-v1"
)

// CoreSupervisedModel stores classifier parameters and training provenance. Proxy training stays a challenger.
type CoreSupervisedModel struct {
	LabelBasis       string                      `json:"labelBasis,omitempty"`
	ValidationMethod string                      `json:"validationMethod,omitempty"`
	ChallengerReady  bool                        `json:"challengerReady"`
	Contract         string                      `json:"contract"`
	ModelVersion     string                      `json:"modelVersion"`
	TrainedAtUtc     string                      `json:"trainedAtUtc"`
	PositiveRows     int                         `json:"positiveRows"`
	NegativeRows     int                         `json:"negativeRows"`
	ValidationAUC    float64                     `json:"validationAuc"`
	NormalFPRate     float64                     `json:"normalFpRate"`
	Promoted         bool                        `json:"promoted"`
	FeatureMeans     [iForestNumFeatures]float64 `json:"featureMeans"`
	FeatureStds      [iForestNumFeatures]float64 `json:"featureStds"`
	FeatureActive    [iForestNumFeatures]bool    `json:"featureActive"`
	Weights          [iForestNumFeatures]float64 `json:"weights"`
	Bias             float64                     `json:"bias"`
}

// CoreQualityReport tracks live drift (PSI), per-rule volume, top risky corridors, supervised challenger status,
// Phase 5.1 Uncertainty Sampling queue count, and Phase 6.1 Auto-Rollback Safety Guard telemetry.
type CoreQualityReport struct {
	LabelBasis               string            `json:"labelBasis"`
	ValidationMethod         string            `json:"validationMethod"`
	FraudAccuracyEstablished bool              `json:"fraudAccuracyEstablished"`
	Configuration            string            `json:"configuration,omitempty"`
	RollbackAcknowledged     bool              `json:"rollbackAcknowledged"`
	RestoredModelDigests     map[string]string `json:"restoredModelDigests,omitempty"`

	PopulationRows            int     `json:"populationRows"`
	AlertRateAvailable        bool    `json:"alertRateAvailable"`
	AlertRateBasis            string  `json:"alertRateBasis"`
	FeatureSampleAlertRatePct float64 `json:"featureSampleAlertRatePct"`
	RollbackSucceeded         bool    `json:"rollbackSucceeded"`
	RestoredModelVersion      string  `json:"restoredModelVersion,omitempty"`

	Contract              string         `json:"contract"`
	GeneratedAtUtc        string         `json:"generatedAtUtc"`
	LiveRows              int            `json:"liveRows"`
	HistoricalRows        int            `json:"historicalRows"`
	AmountPSI             float64        `json:"amountPsi"`
	DriftStatus           string         `json:"driftStatus"` // STABLE | MODERATE_DRIFT | SIGNIFICANT_DRIFT | INSUFFICIENT_LIVE_DATA
	LiveAlertRatePct      float64        `json:"liveAlertRatePct"`
	AutoRollbackTriggered bool           `json:"autoRollbackTriggered"`
	RollbackReason        string         `json:"rollbackReason,omitempty"`
	UncertaintyQueueCount int            `json:"uncertaintyQueueCount"`
	AlertRowsInStore      int            `json:"alertRowsInStore"`
	RuleHitCounts         map[string]int `json:"ruleHitCounts"`
	TopCorridors          []CorridorRank `json:"topCorridors"`
	SupervisedReady       bool           `json:"supervisedReady"`
	SupervisedPosRows     int            `json:"supervisedPosRows"`
	SupervisedAUC         float64        `json:"supervisedAuc"`
	SupervisedFPRate      float64        `json:"supervisedFpRate"`
	SupervisedStatus      string         `json:"supervisedStatus"` // PROMOTED | SHADOW_GATED | ROLLBACK_PROTECTED | AWAITING_LABELS
}

// UncertaintyReviewItem is a Zero-PII Phase 5.1 Active-Learning review candidate (most uncertain predictions).
type UncertaintyReviewItem struct {
	SourceID         int64    `json:"sourceId"`
	TxTimeLao        string   `json:"txTimeLao"`
	FromMember       string   `json:"fromMember"`
	ToMember         string   `json:"toMember"`
	SenderPrefix12   string   `json:"senderPrefix12"`
	ReceiverPrefix12 string   `json:"receiverPrefix12"`
	AmountLak        int64    `json:"amountLak"`
	Currency         string   `json:"currency"`
	SupervisedProb   float64  `json:"supervisedProb"`
	UncertaintyScore float64  `json:"uncertaintyScore"`
	AnomalyScore     int      `json:"anomalyScore"`
	RuleScore        int      `json:"ruleScore"`
	MatchedRules     []string `json:"matchedRules,omitempty"`
	ReviewReason     string   `json:"reviewReason"`
}

type UncertaintyQueueReport struct {
	Contract       string                  `json:"contract"`
	GeneratedAtUtc string                  `json:"generatedAtUtc"`
	Count          int                     `json:"count"`
	Items          []UncertaintyReviewItem `json:"items"`
}

type CorridorRank struct {
	Corridor string `json:"corridor"`
	Rows     int    `json:"rows"`
	Alerts   int    `json:"alerts"`
}

func sigmoid(z float64) float64 {
	if z > 35 {
		return 1.0
	}
	if z < -35 {
		return 0.0
	}
	return 1.0 / (1.0 + math.Exp(-z))
}

// computeROC_AUC computes exact Wilcoxon-Mann-Whitney ROC-AUC on validation predictions.
func computeROC_AUC(preds []float64, labels []int) float64 {
	type pair struct {
		p float64
		y int
	}
	n := len(preds)
	if n == 0 {
		return 0
	}
	items := make([]pair, n)
	pos, neg := 0, 0
	for i := 0; i < n; i++ {
		items[i] = pair{p: preds[i], y: labels[i]}
		if labels[i] == 1 {
			pos++
		} else {
			neg++
		}
	}
	if pos == 0 || neg == 0 {
		return 0
	}
	sort.Slice(items, func(i, j int) bool { return items[i].p < items[j].p })
	rankSum := 0.0
	for i := 0; i < n; {
		j := i
		for j < n && items[j].p == items[i].p {
			j++
		}
		avgRank := float64(i+j+1) / 2.0
		for k := i; k < j; k++ {
			if items[k].y == 1 {
				rankSum += avgRank
			}
		}
		i = j
	}
	auc := (rankSum - float64(pos*(pos+1))/2.0) / float64(pos*neg)
	return math.Round(auc*10000) / 10000
}

// ComputeAmountPSI computes Population Stability Index across 8 log10(LAK) buckets.
func ComputeAmountPSI(baseVals, liveVals []float64) float64 {
	if len(baseVals) < 100 || len(liveVals) < 100 {
		return 0
	}
	// Buckets covering 10k LAK (4.0) to 1B+ LAK (9.0+)
	edges := []float64{4.5, 5.0, 5.5, 6.0, 6.5, 7.0, 7.5}
	binOf := func(v float64) int {
		for i, e := range edges {
			if v < e {
				return i
			}
		}
		return len(edges)
	}
	numBins := len(edges) + 1
	bCnt := make([]float64, numBins)
	lCnt := make([]float64, numBins)
	for _, v := range baseVals {
		bCnt[binOf(v)]++
	}
	for _, v := range liveVals {
		lCnt[binOf(v)]++
	}
	psi := 0.0
	bTot, lTot := float64(len(baseVals)), float64(len(liveVals))
	for i := 0; i < numBins; i++ {
		p := math.Max(0.0001, bCnt[i]/bTot)
		q := math.Max(0.0001, lCnt[i]/lTot)
		psi += (q - p) * math.Log(q/p)
	}
	return math.Round(psi*10000) / 10000
}

type labeledSample struct {
	vec    [iForestNumFeatures]float64
	y      int
	weight float64
	ts     string
}

// TrainSupervisedActiveModel fits an entity/rule-proxy challenger. Its metrics cannot authorize serving promotion.
func TrainSupervisedActiveModel(records []FeatureSnapshotRecord, fb *CoreFeedbackState) *CoreSupervisedModel {
	samples := make([]labeledSample, 0, len(records))
	posCnt, negCnt := 0, 0

	for _, r := range records {
		at, valid := parseLaoWallTime(r.TxTimeLao)
		if !valid && r.TxTimeLao == "" && r.SampleReason != "HISTORICAL_1PCT" {
			at, _ = time.Parse(time.RFC3339Nano, r.CapturedAtUtc)
		}
		if at.IsZero() {
			continue
		}
		eventClock := at.UTC().Format("2006-01-02T15:04:05.000000000Z")
		sPref := strings.ToLower(strings.TrimSpace(r.SenderPrefix12))
		rPref := strings.ToLower(strings.TrimSpace(r.ReceiverPrefix12))
		isFraudLbl := fb != nil && fb.Loaded && (fb.confirmedFraud[sPref] || fb.confirmedFraud[rPref])
		isRestr := fb != nil && fb.Loaded && (fb.restricted[sPref] || fb.restricted[rPref])
		isLegitLbl := fb != nil && fb.Loaded && (fb.confirmedLegit[sPref] || fb.confirmedLegit[rPref])
		isAllow := fb != nil && fb.Loaded && (fb.allowlist[sPref] || fb.allowlist[rPref])

		if isFraudLbl {
			samples = append(samples, labeledSample{vec: extractIForestVector(r), y: 1, weight: 4.0, ts: eventClock})
			posCnt++
		} else if isRestr {
			samples = append(samples, labeledSample{vec: extractIForestVector(r), y: 1, weight: 3.0, ts: eventClock})
			posCnt++
		} else if isLegitLbl {
			samples = append(samples, labeledSample{vec: extractIForestVector(r), y: 0, weight: 3.0, ts: eventClock})
			negCnt++
		} else if isAllow {
			samples = append(samples, labeledSample{vec: extractIForestVector(r), y: 0, weight: 2.5, ts: eventClock})
			negCnt++
		} else if r.AlertEligible == 1 && len(r.MatchedRules) >= 2 {
			// Weak-supervision positive only when >= 2 independent rules corroborated and NOT allowlisted/FP
			samples = append(samples, labeledSample{vec: extractIForestVector(r), y: 1, weight: 1.5, ts: eventClock})
			posCnt++
		} else if r.SampleReason == "NORMAL_1PCT" || r.SampleReason == "HISTORICAL_1PCT" {
			samples = append(samples, labeledSample{vec: extractIForestVector(r), y: 0, weight: 1.0, ts: eventClock})
			negCnt++
		}
	}

	model := &CoreSupervisedModel{
		Contract:         CoreSupervisedContract,
		LabelBasis:       "ENTITY_AND_RULE_PROXY",
		ValidationMethod: "COMMON_EVENT_TIME_75_25",
		ModelVersion:     "SUP-" + time.Now().UTC().Format("20060102T150405Z"),
		TrainedAtUtc:     time.Now().UTC().Format(time.RFC3339),
		PositiveRows:     posCnt,
		NegativeRows:     negCnt,
		Promoted:         false,
	}
	if posCnt < 8 || negCnt < 100 {
		return model
	}

	// All classes share one event-time boundary. Equal-time rows stay on one side.
	sort.SliceStable(samples, func(i, j int) bool { return samples[i].ts < samples[j].ts })
	boundary := samples[len(samples)*3/4].ts
	var trainSet, valSet []labeledSample
	trainPos, trainNeg, valPos, valNeg := 0, 0, 0, 0
	for _, sample := range samples {
		if sample.ts < boundary {
			trainSet = append(trainSet, sample)
			if sample.y == 1 {
				trainPos++
			} else {
				trainNeg++
			}
		} else {
			valSet = append(valSet, sample)
			if sample.y == 1 {
				valPos++
			} else {
				valNeg++
			}
		}
	}
	if trainPos < 4 || trainNeg < 50 || valPos < 2 || valNeg < 1 {
		return model
	}
	if trainNeg > 25000 {
		retained := make([]labeledSample, 0, trainPos+25000)
		seen, kept := 0, 0
		for _, sample := range trainSet {
			if sample.y == 1 {
				retained = append(retained, sample)
				continue
			}
			seen++
			if seen*25000/trainNeg > kept {
				retained = append(retained, sample)
				kept++
			}
		}
		trainSet, trainNeg = retained, kept
	}
	fitCoreSupervised(model, trainSet, trainPos, trainNeg)
	model.ValidationAUC, model.NormalFPRate = evaluateCoreSupervised(model, valSet)
	model.ChallengerReady = model.ValidationAUC >= 0.75 && model.NormalFPRate <= 0.01
	// Promotion needs transaction-level outcomes and a reviewed holdout. Bank workflow is deferred.
	model.Promoted = false
	return model
}

func fitCoreSupervised(model *CoreSupervisedModel, trainSet []labeledSample, positive, negative int) {
	// Compute feature mean/std strictly on trainSet
	var means, stds [iForestNumFeatures]float64
	var active [iForestNumFeatures]bool
	tn := float64(len(trainSet))
	for _, s := range trainSet {
		for f := 0; f < iForestNumFeatures; f++ {
			means[f] += s.vec[f]
		}
	}
	for f := 0; f < iForestNumFeatures; f++ {
		means[f] /= tn
	}
	for _, s := range trainSet {
		for f := 0; f < iForestNumFeatures; f++ {
			d := s.vec[f] - means[f]
			stds[f] += d * d
		}
	}
	for f := 0; f < iForestNumFeatures; f++ {
		rawStd := math.Sqrt(stds[f] / tn)
		if rawStd > 0.05 && f != 2 {
			active[f] = true
			stds[f] = rawStd
		} else {
			active[f] = false
			stds[f] = 1.0
		}
	}

	// Balanced batch gradient descent with L2 regularization
	var w [iForestNumFeatures]float64
	bias := -3.0
	posBalance := float64(negative) / math.Max(1.0, float64(positive)*4.0)
	if posBalance > 20.0 {
		posBalance = 20.0
	}
	if posBalance < 1.0 {
		posBalance = 1.0
	}

	const lr = 0.08
	const l2 = 0.01
	for epoch := 0; epoch < 60; epoch++ {
		var gw [iForestNumFeatures]float64
		gb := 0.0
		wSum := 0.0
		for _, s := range trainSet {
			z := bias
			for f := 0; f < iForestNumFeatures; f++ {
				if active[f] {
					z += w[f] * math.Max(-8, math.Min(8, (s.vec[f]-means[f])/stds[f]))
				}
			}
			pred := sigmoid(z)
			sw := s.weight
			if s.y == 1 {
				sw *= posBalance
			}
			err := (pred - float64(s.y)) * sw
			gb += err
			for f := 0; f < iForestNumFeatures; f++ {
				if active[f] {
					gw[f] += err * math.Max(-8, math.Min(8, (s.vec[f]-means[f])/stds[f]))
				}
			}
			wSum += sw
		}
		if wSum <= 0 {
			break
		}
		bias -= lr * (gb / wSum)
		for f := 0; f < iForestNumFeatures; f++ {
			if active[f] {
				w[f] -= lr * ((gw[f] / wSum) + l2*w[f])
			}
		}
	}

	model.FeatureMeans = means
	model.FeatureStds = stds
	model.FeatureActive = active
	model.Weights = w
	model.Bias = math.Round(bias*10000) / 10000
}

func evaluateCoreSupervised(model *CoreSupervisedModel, valSet []labeledSample) (auc, falsePositiveRate float64) {
	preds := make([]float64, len(valSet))
	labels := make([]int, len(valSet))
	valNeg, valFP := 0, 0
	for i, s := range valSet {
		p := model.predictRaw(s.vec)
		preds[i] = p
		labels[i] = s.y
		if s.y == 0 {
			valNeg++
			if p >= 0.85 {
				valFP++
			}
		}
	}
	auc = computeROC_AUC(preds, labels)
	if valNeg > 0 {
		falsePositiveRate = math.Round((float64(valFP)/float64(valNeg))*10000) / 10000
	}
	return auc, falsePositiveRate
}

func (m *CoreSupervisedModel) predictRaw(vec [iForestNumFeatures]float64) float64 {
	if m == nil {
		return 0
	}
	z := m.Bias
	for f := 0; f < iForestNumFeatures; f++ {
		if m.FeatureActive[f] {
			z += m.Weights[f] * math.Max(-8, math.Min(8, (vec[f]-m.FeatureMeans[f])/m.FeatureStds[f]))
		}
	}
	return sigmoid(z)
}

func (m *CoreSupervisedModel) PredictProbVec(vec [iForestNumFeatures]float64) float64 {
	if m == nil || !m.Promoted {
		return 0
	}
	return m.predictRaw(vec)
}

func SaveSupervisedModel(path string, m *CoreSupervisedModel) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	gz := gzip.NewWriter(f)
	_, werr := gz.Write(raw)
	cerr := gz.Close()
	ferr := f.Close()
	if werr != nil || cerr != nil || ferr != nil {
		_ = os.Remove(tmp)
		if werr != nil {
			return werr
		}
		if cerr != nil {
			return cerr
		}
		return ferr
	}
	if err := backupModelFile(path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

// BuildUncertaintyQueue selects up to 20 highest-uncertainty live non-alerted transactions
// (Phase 5.1 Active-Learning Uncertainty Sampling) so analysts label the most informative cases first.
func BuildUncertaintyQueue(records []FeatureSnapshotRecord, sup *CoreSupervisedModel, maxItems int) UncertaintyQueueReport {
	if maxItems <= 0 {
		maxItems = 20
	}
	rep := UncertaintyQueueReport{
		Contract:       CoreUncertaintyContract,
		GeneratedAtUtc: time.Now().UTC().Format(time.RFC3339),
		Items:          []UncertaintyReviewItem{},
	}
	seenEntity := map[string]bool{}
	cands := make([]UncertaintyReviewItem, 0, 64)
	for i := len(records) - 1; i >= 0; i-- {
		r := records[i]
		if r.SampleReason == "HISTORICAL_1PCT" || r.AlertEligible == 1 {
			continue
		}
		if r.SenderPrefix12 == "" || seenEntity[r.SenderPrefix12] {
			continue
		}
		prob := 0.0
		uncert := 0.0
		reason := ""
		if sup != nil && sup.Promoted {
			prob = math.Round(sup.predictRaw(extractIForestVector(r))*10000) / 10000
			if prob >= 0.25 && prob <= 0.80 {
				uncert = math.Round((1.0-math.Abs(prob-0.5)*2.0)*1000) / 1000
				reason = "BORDERLINE_CLASSIFIER_BAND"
			}
		}
		if reason == "" && (r.AnomalyScore >= 55 && r.AnomalyScore <= 92 || r.RuleScore >= 40 && r.RuleScore <= 90) {
			mid := float64(r.AnomalyScore)
			if float64(r.RuleScore) > mid {
				mid = float64(r.RuleScore)
			}
			uncert = math.Round((1.0-math.Abs(mid-70.0)/45.0)*1000) / 1000
			if uncert < 0.1 {
				uncert = 0.1
			}
			reason = "ELEVATED_NON_ALERT_REVIEW"
		}
		if reason == "" {
			continue
		}
		seenEntity[r.SenderPrefix12] = true
		cands = append(cands, UncertaintyReviewItem{
			SourceID:         r.SourceID,
			TxTimeLao:        r.TxTimeLao,
			FromMember:       r.FromMember,
			ToMember:         r.ToMember,
			SenderPrefix12:   r.SenderPrefix12,
			ReceiverPrefix12: r.ReceiverPrefix12,
			AmountLak:        r.AmountMinor / 100,
			Currency:         r.Currency,
			SupervisedProb:   prob,
			UncertaintyScore: uncert,
			AnomalyScore:     r.AnomalyScore,
			RuleScore:        r.RuleScore,
			MatchedRules:     r.MatchedRules,
			ReviewReason:     reason,
		})
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].UncertaintyScore != cands[j].UncertaintyScore {
			return cands[i].UncertaintyScore > cands[j].UncertaintyScore
		}
		return cands[i].AmountLak > cands[j].AmountLak
	})
	if len(cands) > maxItems {
		cands = cands[:maxItems]
	}
	rep.Items = cands
	rep.Count = len(cands)
	return rep
}

// RunQualityAndSupervisedCycle computes PSI drift, rule hit telemetry, corridor risk rankings,
// Phase 5.1 Uncertainty Sampling queue, Phase 5 Supervised Active-Learning Challenger, and
// Phase 6.1 Drift/Alert-Spike Auto-Rollback Safety Guard (Zero-PII, offline).
func RunQualityAndSupervisedCycle(featureDir, feedbackPath, supModelPath, qualityPath string) (CoreQualityReport, error) {
	return runQualityAndSupervisedCycle(featureDir, feedbackPath, supModelPath, qualityPath, "")
}

func runQualityAndSupervisedCycle(featureDir, feedbackPath, supModelPath, qualityPath, configuration string) (CoreQualityReport, error) {
	rep := CoreQualityReport{
		Configuration:    configuration,
		Contract:         CoreQualityContract,
		GeneratedAtUtc:   time.Now().UTC().Format(time.RFC3339),
		RuleHitCounts:    map[string]int{},
		TopCorridors:     []CorridorRank{},
		DriftStatus:      "INSUFFICIENT_LIVE_DATA",
		SupervisedStatus: "AWAITING_LABELS",
	}

	var histAmts, liveAmts []float64
	corrMap := map[string]*CorridorRank{}

	allRecs, err := loadAllFeatureFilesSplit(featureDir, &histAmts, &liveAmts, 180000)
	if err != nil {
		return rep, failure("CORE_QUALITY_READ_FAILED")
	}
	rep.HistoricalRows = len(histAmts)
	rep.LiveRows = 0
	for _, record := range allRecs {
		if record.SampleReason != "HISTORICAL_1PCT" {
			rep.LiveRows++
		}
	}

	liveAlerts := 0
	for _, r := range allRecs {
		ck := r.FromMember + "->" + r.ToMember
		cr := corrMap[ck]
		if cr == nil {
			cr = &CorridorRank{Corridor: ck}
			corrMap[ck] = cr
		}
		cr.Rows++
		if r.AlertEligible == 1 {
			rep.AlertRowsInStore++
			cr.Alerts++
			if r.SampleReason != "HISTORICAL_1PCT" {
				liveAlerts++
			}
			for _, id := range r.MatchedRules {
				rep.RuleHitCounts[id]++
			}
		}
	}
	if rep.LiveRows > 0 {
		rep.FeatureSampleAlertRatePct = math.Round((float64(liveAlerts)/float64(rep.LiveRows))*10000) / 100
	}

	rep.AlertRateBasis = "POPULATION_COUNTERS_UNAVAILABLE"
	var servingPopulation *CoreDecisionBatch
	decisionPath := strings.TrimSpace(os.Getenv("LMPS_SHADOW_DECISION_FILE"))
	if decisionPath == "" && qualityPath != "" {
		decisionPath = filepath.Join(filepath.Dir(qualityPath), "core-decision-latest.json")
	}
	if configuration != "" && decisionPath != "" {
		if info, err := os.Stat(decisionPath); err == nil && info.Size() <= 8*1024*1024 {
			if raw, err := os.ReadFile(decisionPath); err == nil {
				var population CoreDecisionBatch
				if json.Unmarshal(raw, &population) == nil {
					generated, clockErr := time.Parse(time.RFC3339Nano, population.GeneratedAtUtc)
					age := time.Since(generated)
					if clockErr == nil && age >= 0 && age <= 2*time.Minute &&
						population.Contract == "lmps-core-decision-batch-v1" && population.Configuration == configuration &&
						population.ScoredRows > 0 && population.AlertedRows >= 0 && population.AlertedRows <= population.ScoredRows {
						servingPopulation = &population
						rep.PopulationRows = population.ScoredRows
						rep.AlertRateAvailable = true
						rep.AlertRateBasis = "LATEST_COMMITTED_BATCH"
						rep.LiveAlertRatePct = 100 * float64(population.AlertedRows) / float64(population.ScoredRows)
					}
				}
			}
		}
	}
	if len(histAmts) >= 100 && len(liveAmts) >= 100 {
		rep.AmountPSI = ComputeAmountPSI(histAmts, liveAmts)
		switch {
		case rep.AmountPSI >= 0.25:
			rep.DriftStatus = "SIGNIFICANT_DRIFT"
		case rep.AmountPSI >= 0.10:
			rep.DriftStatus = "MODERATE_DRIFT"
		default:
			rep.DriftStatus = "STABLE"
		}
	}

	ranked := make([]CorridorRank, 0, len(corrMap))
	for _, v := range corrMap {
		ranked = append(ranked, *v)
	}
	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].Alerts != ranked[j].Alerts {
			return ranked[i].Alerts > ranked[j].Alerts
		}
		return ranked[i].Rows > ranked[j].Rows
	})
	if len(ranked) > 12 {
		ranked = ranked[:12]
	}
	rep.TopCorridors = ranked

	var fb *CoreFeedbackState
	if feedbackPath != "" {
		fb, _ = LoadCoreFeedback(feedbackPath)
	}
	sup := TrainSupervisedActiveModel(allRecs, fb)
	rep.LabelBasis = sup.LabelBasis
	rep.ValidationMethod = sup.ValidationMethod
	rep.SupervisedPosRows = sup.PositiveRows
	rep.SupervisedAUC = sup.ValidationAUC
	rep.SupervisedFPRate = sup.NormalFPRate

	// Phase 6.1 Automated Drift & Alert-Spike Safety Gate (Auto-Rollback Guard)
	rollbackReason := ""
	if rep.DriftStatus == "SIGNIFICANT_DRIFT" {
		rollbackReason = "PSI_SIGNIFICANT_DRIFT_GE_0.25"
	} else if rep.AlertRateAvailable && rep.PopulationRows >= 200 && rep.LiveAlertRatePct > 15.0 {
		rollbackReason = "LIVE_ALERT_RATE_SPIKE_GT_15PCT"
	}
	if rollbackReason != "" {
		rep.AutoRollbackTriggered = true
		rep.RollbackReason = rollbackReason
		rep.SupervisedStatus = "ROLLBACK_FAILED"
		rep.SupervisedReady = false
		rep.RestoredModelDigests = map[string]string{}
		rep.RollbackSucceeded = restoreModelBackup(supModelPath, CoreSupervisedContract)
		if restored, err := LoadSupervisedModel(supModelPath); err == nil && rep.RollbackSucceeded {
			rep.RestoredModelVersion = restored.ModelVersion
			rep.RestoredModelDigests["supervised"] = coreModelDigest(restored)
		} else {
			rep.RollbackSucceeded = false
		}
		if iforestPath := strings.TrimSpace(os.Getenv("LMPS_SHADOW_ML_MODEL_FILE")); iforestPath != "" {
			if !restoreModelBackup(iforestPath, CoreIForestContract) {
				rep.RollbackSucceeded = false
			} else if restored, err := LoadIForestModel(iforestPath); err == nil {
				rep.RestoredModelDigests["iforest"] = coreModelDigest(restored)
			} else {
				rep.RollbackSucceeded = false
			}
		}
		if rep.RollbackSucceeded {
			rep.SupervisedStatus = "ROLLBACK_RESTORED_PENDING_RELOAD"
			rep.RollbackAcknowledged = servingPopulation != nil
			for kind, digest := range rep.RestoredModelDigests {
				if servingPopulation == nil || servingPopulation.ModelDigests[kind] != digest {
					rep.RollbackAcknowledged = false
				}
			}
			if rep.RollbackAcknowledged {
				rep.SupervisedStatus = "ROLLBACK_PROTECTED"
			}
		}
	} else if sup.PositiveRows >= 8 {
		rep.SupervisedStatus = "PROXY_CHALLENGER_ONLY"
		if supModelPath != "" {
			if err := SaveSupervisedModel(supModelPath+".candidate", sup); err != nil {
				return rep, failure("CORE_SUPERVISED_CANDIDATE_WRITE_FAILED")
			}
		}
	}

	// Phase 5.1 Uncertainty Sampling Queue (top 20 highest-leverage cases for analyst labeling)
	uq := BuildUncertaintyQueue(allRecs, sup, 20)
	rep.UncertaintyQueueCount = uq.Count
	uqPath := strings.TrimSpace(os.Getenv("LMPS_SHADOW_UNCERTAINTY_FILE"))
	if uqPath == "" && qualityPath != "" {
		uqPath = filepath.Join(filepath.Dir(qualityPath), "uncertainty-queue.json")
	}
	if uqPath != "" {
		if raw, merr := json.MarshalIndent(uq, "", "  "); merr == nil {
			if writeFileAtomic(uqPath, raw, 0o600) != nil {
				return rep, failure("CORE_UNCERTAINTY_WRITE_FAILED")
			}
		}
	}

	if qualityPath != "" {
		if raw, merr := json.MarshalIndent(rep, "", "  "); merr == nil {
			if writeFileAtomic(qualityPath, raw, 0o600) != nil {
				return rep, failure("CORE_QUALITY_WRITE_FAILED")
			}
		}
	}
	if rep.SupervisedStatus == "ROLLBACK_FAILED" {
		return rep, failure("CORE_MODEL_TRANSITION_FAILED")
	}
	return rep, nil
}

func loadAllFeatureFilesSplit(featureDir string, histAmts, liveAmts *[]float64, maxRows int) ([]FeatureSnapshotRecord, error) {
	records, err := LoadFeatureSnapshotsFromDir(featureDir, maxRows)
	if err != nil {
		return nil, err
	}
	for _, record := range records {
		if !record.PopulationSample || record.LogAmountLak <= 0 {
			continue
		}
		if record.SampleReason == "HISTORICAL_1PCT" {
			*histAmts = append(*histAmts, record.LogAmountLak)
		} else {
			*liveAmts = append(*liveAmts, record.LogAmountLak)
		}
	}
	return records, nil
}
