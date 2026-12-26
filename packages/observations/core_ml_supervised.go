package observations

import (
	"bufio"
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

// CoreSupervisedModel is a Phase 5 time-ordered Walk-Forward Active-Learning classifier
// trained from verified Portal labels + restrictions + false-positive feedback + normal 1% snapshots.
type CoreSupervisedModel struct {
	Contract       string                      `json:"contract"`
	ModelVersion   string                      `json:"modelVersion"`
	TrainedAtUtc   string                      `json:"trainedAtUtc"`
	PositiveRows   int                         `json:"positiveRows"`
	NegativeRows   int                         `json:"negativeRows"`
	ValidationAUC  float64                     `json:"validationAuc"`
	NormalFPRate   float64                     `json:"normalFpRate"`
	Promoted       bool                        `json:"promoted"`
	FeatureMeans   [iForestNumFeatures]float64 `json:"featureMeans"`
	FeatureStds    [iForestNumFeatures]float64 `json:"featureStds"`
	FeatureActive  [iForestNumFeatures]bool    `json:"featureActive"`
	Weights        [iForestNumFeatures]float64 `json:"weights"`
	Bias           float64                     `json:"bias"`
}

// CoreQualityReport tracks live drift (PSI), per-rule volume, top risky corridors, supervised challenger status,
// Phase 5.1 Uncertainty Sampling queue count, and Phase 6.1 Auto-Rollback Safety Guard telemetry.
type CoreQualityReport struct {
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

// TrainSupervisedActiveModel trains a class-balanced L2 logistic classifier with strict 75/25 walk-forward
// time-ordered validation and Champion/Challenger promotion gates (AUC >= 0.75, NormalFP <= 1%).
func TrainSupervisedActiveModel(records []FeatureSnapshotRecord, fb *CoreFeedbackState) *CoreSupervisedModel {
	type labeledSample struct {
		vec    [iForestNumFeatures]float64
		y      int
		weight float64
		ts     string
	}
	samples := make([]labeledSample, 0, len(records))
	posCnt, negCnt := 0, 0

	for _, r := range records {
		sPref := strings.ToLower(strings.TrimSpace(r.SenderPrefix12))
		rPref := strings.ToLower(strings.TrimSpace(r.ReceiverPrefix12))
		isFraudLbl := fb != nil && fb.Loaded && (fb.confirmedFraud[sPref] || fb.confirmedFraud[rPref])
		isRestr := fb != nil && fb.Loaded && (fb.restricted[sPref] || fb.restricted[rPref])
		isLegitLbl := fb != nil && fb.Loaded && (fb.confirmedLegit[sPref] || fb.confirmedLegit[rPref])
		isAllow := fb != nil && fb.Loaded && (fb.allowlist[sPref] || fb.allowlist[rPref])

		if isFraudLbl {
			samples = append(samples, labeledSample{vec: extractIForestVector(r), y: 1, weight: 4.0, ts: r.CapturedAtUtc})
			posCnt++
		} else if isRestr {
			samples = append(samples, labeledSample{vec: extractIForestVector(r), y: 1, weight: 3.0, ts: r.CapturedAtUtc})
			posCnt++
		} else if isLegitLbl {
			samples = append(samples, labeledSample{vec: extractIForestVector(r), y: 0, weight: 3.0, ts: r.CapturedAtUtc})
			negCnt++
		} else if isAllow {
			samples = append(samples, labeledSample{vec: extractIForestVector(r), y: 0, weight: 2.5, ts: r.CapturedAtUtc})
			negCnt++
		} else if r.AlertEligible == 1 && len(r.MatchedRules) >= 2 {
			// Weak-supervision positive only when >= 2 independent rules corroborated and NOT allowlisted/FP
			samples = append(samples, labeledSample{vec: extractIForestVector(r), y: 1, weight: 1.5, ts: r.CapturedAtUtc})
			posCnt++
		} else if r.SampleReason == "NORMAL_1PCT" || r.SampleReason == "HISTORICAL_1PCT" {
			samples = append(samples, labeledSample{vec: extractIForestVector(r), y: 0, weight: 1.0, ts: r.CapturedAtUtc})
			negCnt++
		}
	}

	model := &CoreSupervisedModel{
		Contract:     CoreSupervisedContract,
		ModelVersion: "SUP-" + time.Now().UTC().Format("20060102T150405Z"),
		TrainedAtUtc: time.Now().UTC().Format(time.RFC3339),
		PositiveRows: posCnt,
		NegativeRows: negCnt,
		Promoted:     false,
	}
	if posCnt < 8 || negCnt < 100 {
		return model
	}

	// Time-ordered split: first 75% train, last 25% out-of-time validation (zero future leakage)
	sort.Slice(samples, func(i, j int) bool { return samples[i].ts < samples[j].ts })
	// Cap negatives for fast balanced optimization
	var posList, negList []labeledSample
	for _, s := range samples {
		if s.y == 1 {
			posList = append(posList, s)
		} else {
			negList = append(negList, s)
		}
	}
	if len(negList) > 25000 {
		step := len(negList) / 25000
		sub := make([]labeledSample, 0, 25000)
		for i := 0; i < len(negList) && len(sub) < 25000; i += step {
			sub = append(sub, negList[i])
		}
		negList = sub
	}
	splitPos := (len(posList) * 3) / 4
	splitNeg := (len(negList) * 3) / 4
	if splitPos < 4 || len(posList)-splitPos < 2 || splitNeg < 50 {
		return model
	}
	trainSet := append(append([]labeledSample{}, posList[:splitPos]...), negList[:splitNeg]...)
	valSet := append(append([]labeledSample{}, posList[splitPos:]...), negList[splitNeg:]...)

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
	posBalance := float64(splitNeg) / math.Max(1.0, float64(splitPos)*4.0)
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

	// Out-of-time validation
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
	model.ValidationAUC = computeROC_AUC(preds, labels)
	if valNeg > 0 {
		model.NormalFPRate = math.Round((float64(valFP)/float64(valNeg))*10000) / 10000
	}
	model.Promoted = model.ValidationAUC >= 0.75 && model.NormalFPRate <= 0.01
	return model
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
	backupModelFile(path)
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
	rep := CoreQualityReport{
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
	rep.LiveRows = len(liveAmts)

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
		rep.LiveAlertRatePct = math.Round((float64(liveAlerts)/float64(rep.LiveRows))*10000) / 100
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
	rep.SupervisedPosRows = sup.PositiveRows
	rep.SupervisedAUC = sup.ValidationAUC
	rep.SupervisedFPRate = sup.NormalFPRate

	// Phase 6.1 Automated Drift & Alert-Spike Safety Gate (Auto-Rollback Guard)
	rollbackReason := ""
	if rep.DriftStatus == "SIGNIFICANT_DRIFT" {
		rollbackReason = "PSI_SIGNIFICANT_DRIFT_GE_0.25"
	} else if rep.LiveRows >= 200 && rep.LiveAlertRatePct > 15.0 {
		rollbackReason = "LIVE_ALERT_RATE_SPIKE_GT_15PCT"
	}
	if rollbackReason != "" {
		rep.AutoRollbackTriggered = true
		rep.RollbackReason = rollbackReason
		rep.SupervisedStatus = "ROLLBACK_PROTECTED"
		rep.SupervisedReady = false
		_ = restoreModelBackup(supModelPath)
		if iforestPath := strings.TrimSpace(os.Getenv("LMPS_SHADOW_ML_MODEL_FILE")); iforestPath != "" {
			_ = restoreModelBackup(iforestPath)
		}
	} else {
		rep.SupervisedReady = sup.Promoted
		if sup.Promoted {
			rep.SupervisedStatus = "PROMOTED"
			if supModelPath != "" {
				_ = SaveSupervisedModel(supModelPath, sup)
			}
		} else if sup.PositiveRows >= 8 {
			rep.SupervisedStatus = "SHADOW_GATED"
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
			_ = writeFileAtomic(uqPath, raw, 0o600)
		}
	}

	if qualityPath != "" {
		if raw, merr := json.MarshalIndent(rep, "", "  "); merr == nil {
			_ = writeFileAtomic(qualityPath, raw, 0o600)
		}
	}
	return rep, nil
}

func loadAllFeatureFilesSplit(featureDir string, histAmts, liveAmts *[]float64, maxRows int) ([]FeatureSnapshotRecord, error) {
	entries, err := os.ReadDir(featureDir)
	if err != nil {
		return nil, err
	}
	files := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".jsonl") {
			files = append(files, e.Name())
		}
	}
	sort.Strings(files)
	out := make([]FeatureSnapshotRecord, 0, 16384)
	for _, name := range files {
		isHist := name == "features-historical.jsonl"
		f, err := os.Open(filepath.Join(featureDir, name))
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			var rec FeatureSnapshotRecord
			if json.Unmarshal(sc.Bytes(), &rec) == nil && rec.Contract == CoreFeatureSnapContract {
				out = append(out, rec)
				if rec.LogAmountLak > 0 {
					if isHist {
						*histAmts = append(*histAmts, rec.LogAmountLak)
					} else {
						*liveAmts = append(*liveAmts, rec.LogAmountLak)
					}
				}
				if maxRows > 0 && len(out) >= maxRows {
					f.Close()
					return out, nil
				}
			}
		}
		f.Close()
	}
	return out, nil
}
