package observations

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	CoreIForestContract   = "lmps-core-iforest-v1"
	CoreMLSummaryContract = "lmps-core-ml-summary-v1"
	iForestNumTrees       = 256
	iForestSampleSize     = 256
	iForestMaxDepth       = 10
	iForestNumFeatures    = 18
)

var iForestFeatureNames = [iForestNumFeatures]string{
	"logAmountLak",
	"isP2p",
	"hourLao",
	"isNightHour",
	"txCnt60s",
	"txCnt300s",
	"txCnt3600s",
	"logAmtSum300s",
	"distinctRecv5m",
	"distinctSend60m",
	"distinctBanks60m",
	"logInflow60m",
	"logOutflow60m",
	"outflowRatio60m",
	"abuseFails5m",
	"logAmtVsP50",
	"logAmtVsP95",
	"noveltyIndex",
}

// iTreeNode is a compact binary isolation tree node (negative Left means leaf with Size).
type iTreeNode struct {
	Feature int     `json:"f,omitempty"`
	Split   float64 `json:"s,omitempty"`
	Left    int     `json:"l"` // -1 for leaf
	Right   int     `json:"r,omitempty"`
	Size    int     `json:"n,omitempty"`
}

// CorridorStats holds per-corridor robust median & MAD of log10(amountLak + 1).
type CorridorStats struct {
	Median float64 `json:"median"`
	MAD    float64 `json:"mad"`
	Count  int     `json:"count"`
}

// CoreIForestModel is a strictly Zero-PII, SHA-256 versioned pure-Go Isolation Forest + Corridor Z-Score model.
type CoreIForestModel struct {
	Contract          string                      `json:"contract"`
	ModelVersion      string                      `json:"modelVersion"`
	TrainedAtUtc      string                      `json:"trainedAtUtc"`
	TrainingRows      int                         `json:"trainingRows"`
	NumTrees          int                         `json:"numTrees"`
	SampleSize        int                         `json:"sampleSize"`
	FeatureMeans      [iForestNumFeatures]float64 `json:"featureMeans"`
	FeatureStds       [iForestNumFeatures]float64 `json:"featureStds"`
	FeatureActive     [iForestNumFeatures]bool    `json:"featureActive"`
	CalibP90          float64                     `json:"calibP90"`
	CalibP95          float64                     `json:"calibP95"`
	CalibP99          float64                     `json:"calibP99"`
	CalibP999         float64                     `json:"calibP999"`
	CorridorStats     map[string]CorridorStats    `json:"corridorStats"`
	CorridorSlotStats map[string]CorridorStats    `json:"corridorSlotStats,omitempty"`
	Trees             [][]iTreeNode               `json:"trees"`
}

type CoreMLSummary struct {
	SelectionMethod        string  `json:"selectionMethod,omitempty"`
	SelectedRows           int     `json:"selectedRows,omitempty"`
	SelectedHistoricalRows int     `json:"selectedHistoricalRows,omitempty"`
	Contract               string  `json:"contract"`
	ModelVersion           string  `json:"modelVersion"`
	ModelSHA256            string  `json:"modelSha256"`
	TrainedAtUtc           string  `json:"trainedAtUtc"`
	TrainingRows           int     `json:"trainingRows"`
	NumTrees               int     `json:"numTrees"`
	CorridorsLearned       int     `json:"corridorsLearned"`
	CalibP95Raw            float64 `json:"calibP95Raw"`
	CalibP99Raw            float64 `json:"calibP99Raw"`
	CalibP999Raw           float64 `json:"calibP999Raw"`
	Ready                  bool    `json:"ready"`
}

func extractIForestVector(s FeatureSnapshotRecord) [iForestNumFeatures]float64 {
	novelty := float64(s.IsNewRecipient + s.IsNewCorridor + s.IsUnusualHour)
	return [iForestNumFeatures]float64{
		s.LogAmountLak,
		float64(s.IsP2P),
		float64(s.HourLao),
		float64(s.IsNightHour),
		float64(s.TxCnt60s),
		float64(s.TxCnt300s),
		float64(s.TxCnt3600s),
		math.Log1p(math.Max(0, float64(s.AmtSum300sLak))),
		float64(s.DistinctRecv5m),
		float64(s.DistinctSend60m),
		float64(s.DistinctBanks60m),
		math.Log1p(math.Max(0, float64(s.Inflow60mLak))),
		math.Log1p(math.Max(0, float64(s.Outflow60mLak))),
		s.OutflowRatio60m,
		float64(s.AbuseFails5m),
		math.Log1p(math.Max(0, s.AmtVsP50Ratio)),
		math.Log1p(math.Max(0, s.AmtVsP95Ratio)),
		novelty,
	}
}

func harmonicAvgPath(n int) float64 {
	if n <= 1 {
		return 0
	}
	if n == 2 {
		return 1
	}
	fn := float64(n)
	return 2.0*(math.Log(fn-1.0)+0.5772156649) - (2.0 * (fn - 1.0) / fn)
}

func buildITree(data [][iForestNumFeatures]float64, indices []int, depth, maxDepth int, rng *rand.Rand, nodes *[]iTreeNode) int {
	idx := len(*nodes)
	*nodes = append(*nodes, iTreeNode{Left: -1, Size: len(indices)})
	if depth >= maxDepth || len(indices) <= 1 {
		return idx
	}

	// Pick a random feature with non-zero variance among this subset
	perm := rng.Perm(iForestNumFeatures)
	chosenF := -1
	minV, maxV := 0.0, 0.0
	for _, f := range perm {
		lo, hi := data[indices[0]][f], data[indices[0]][f]
		for _, r := range indices[1:] {
			v := data[r][f]
			if v < lo {
				lo = v
			}
			if v > hi {
				hi = v
			}
		}
		if hi-lo > 1e-9 {
			chosenF = f
			minV, maxV = lo, hi
			break
		}
	}
	if chosenF == -1 {
		return idx
	}

	split := minV + rng.Float64()*(maxV-minV)
	leftIdx := make([]int, 0, len(indices)/2)
	rightIdx := make([]int, 0, len(indices)/2)
	for _, r := range indices {
		if data[r][chosenF] < split {
			leftIdx = append(leftIdx, r)
		} else {
			rightIdx = append(rightIdx, r)
		}
	}
	if len(leftIdx) == 0 || len(rightIdx) == 0 {
		return idx
	}

	lChild := buildITree(data, leftIdx, depth+1, maxDepth, rng, nodes)
	rChild := buildITree(data, rightIdx, depth+1, maxDepth, rng, nodes)
	(*nodes)[idx] = iTreeNode{
		Feature: chosenF,
		Split:   split,
		Left:    lChild,
		Right:   rChild,
		Size:    len(indices),
	}
	return idx
}

func treePathLength(nodes []iTreeNode, vec [iForestNumFeatures]float64) float64 {
	if len(nodes) == 0 {
		return 0
	}
	cur := 0
	depth := 0.0
	for cur >= 0 && cur < len(nodes) {
		nd := nodes[cur]
		if nd.Left < 0 {
			return depth + harmonicAvgPath(nd.Size)
		}
		if vec[nd.Feature] < nd.Split {
			cur = nd.Left
		} else {
			cur = nd.Right
		}
		depth += 1.0
	}
	return depth
}

func floatQuantile(sorted []float64, q float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	pos := q * float64(len(sorted)-1)
	i := int(pos)
	if i >= len(sorted)-1 {
		return sorted[len(sorted)-1]
	}
	frac := pos - float64(i)
	return sorted[i]*(1-frac) + sorted[i+1]*frac
}

// TrainIForestModel trains a 128-tree Isolation Forest + per-corridor robust Z-score stats on Zero-PII snapshots.
func TrainIForestModel(records []FeatureSnapshotRecord) (*CoreIForestModel, error) {
	if len(records) < 32 {
		return nil, failure("CORE_ML_INSUFFICIENT_TRAINING_ROWS")
	}

	// Spread the bounded training sample across the selected window, including its newest row.
	used := records
	if len(used) > 120000 {
		sub := make([]FeatureSnapshotRecord, 120000)
		for i := range sub {
			sub[i] = used[i*(len(used)-1)/(len(sub)-1)]
		}
		used = sub
	}

	vecs := make([][iForestNumFeatures]float64, len(used))
	corridorAmts := map[string][]float64{}
	corridorSlotAmts := map[string][]float64{}
	var means, stds [iForestNumFeatures]float64
	var active [iForestNumFeatures]bool

	for i, r := range used {
		v := extractIForestVector(r)
		vecs[i] = v
		for f := 0; f < iForestNumFeatures; f++ {
			means[f] += v[f]
		}
		if r.FromMember != "" && r.ToMember != "" && r.LogAmountLak > 0 {
			ck := r.FromMember + "->" + r.ToMember
			if len(corridorAmts[ck]) < 5000 {
				corridorAmts[ck] = append(corridorAmts[ck], r.LogAmountLak)
			}
			slot := "DAY"
			if r.IsNightHour == 1 {
				slot = "NIGHT"
			}
			sk := ck + "|" + slot
			if len(corridorSlotAmts[sk]) < 3000 {
				corridorSlotAmts[sk] = append(corridorSlotAmts[sk], r.LogAmountLak)
			}
		}
	}
	n := float64(len(vecs))
	for f := 0; f < iForestNumFeatures; f++ {
		means[f] /= n
	}
	for _, v := range vecs {
		for f := 0; f < iForestNumFeatures; f++ {
			d := v[f] - means[f]
			stds[f] += d * d
		}
	}
	for f := 0; f < iForestNumFeatures; f++ {
		rawStd := math.Sqrt(stds[f] / n)
		if rawStd > 0.05 {
			active[f] = true
			stds[f] = rawStd
		} else {
			active[f] = false
			stds[f] = 1.0
		}
	}

	// Corridor & Corridor x Day/Night Slot robust Median & MAD
	computeRobustMap := func(src map[string][]float64) map[string]CorridorStats {
		out := make(map[string]CorridorStats, len(src))
		for ck, vals := range src {
			if len(vals) < 10 {
				continue
			}
			sort.Float64s(vals)
			med := floatQuantile(vals, 0.5)
			devs := make([]float64, len(vals))
			for i, x := range vals {
				devs[i] = math.Abs(x - med)
			}
			sort.Float64s(devs)
			mad := floatQuantile(devs, 0.5)
			if mad < 0.08 {
				mad = 0.08
			}
			out[ck] = CorridorStats{
				Median: math.Round(med*1000) / 1000,
				MAD:    math.Round(mad*1000) / 1000,
				Count:  len(vals),
			}
		}
		return out
	}
	cStats := computeRobustMap(corridorAmts)
	cSlotStats := computeRobustMap(corridorSlotAmts)

	sampleSz := iForestSampleSize
	if len(vecs) < sampleSz {
		sampleSz = len(vecs)
	}
	rng := rand.New(rand.NewSource(20261226))
	trees := make([][]iTreeNode, iForestNumTrees)
	subIdx := make([]int, sampleSz)
	for t := 0; t < iForestNumTrees; t++ {
		for j := 0; j < sampleSz; j++ {
			subIdx[j] = rng.Intn(len(vecs))
		}
		nodes := make([]iTreeNode, 0, sampleSz*2)
		buildITree(vecs, subIdx, 0, iForestMaxDepth, rng, &nodes)
		trees[t] = nodes
	}

	model := &CoreIForestModel{
		Contract:          CoreIForestContract,
		ModelVersion:      "IF256-" + time.Now().UTC().Format("20060102T150405Z"),
		TrainedAtUtc:      time.Now().UTC().Format(time.RFC3339),
		TrainingRows:      len(vecs),
		NumTrees:          iForestNumTrees,
		SampleSize:        sampleSz,
		FeatureMeans:      means,
		FeatureStds:       stds,
		FeatureActive:     active,
		CorridorStats:     cStats,
		CorridorSlotStats: cSlotStats,
		Trees:             trees,
	}

	// Empirical quantile calibration on training population
	rawScores := make([]float64, len(vecs))
	for i, v := range vecs {
		rawScores[i] = model.rawScoreVec(v)
	}
	sort.Float64s(rawScores)
	model.CalibP90 = floatQuantile(rawScores, 0.90)
	model.CalibP95 = floatQuantile(rawScores, 0.95)
	model.CalibP99 = floatQuantile(rawScores, 0.99)
	model.CalibP999 = floatQuantile(rawScores, 0.999)
	if model.CalibP99 <= model.CalibP95 {
		model.CalibP99 = model.CalibP95 + 0.04
	}
	if model.CalibP999 <= model.CalibP99 {
		model.CalibP999 = model.CalibP99 + 0.04
	}
	return model, nil
}

func (m *CoreIForestModel) rawScoreVec(vec [iForestNumFeatures]float64) float64 {
	if m == nil || len(m.Trees) == 0 {
		return 0
	}
	cn := harmonicAvgPath(m.SampleSize)
	if cn <= 0 {
		return 0
	}
	sumPath := 0.0
	for _, tree := range m.Trees {
		sumPath += treePathLength(tree, vec)
	}
	avgPath := sumPath / float64(len(m.Trees))
	return math.Pow(2.0, -avgPath/cn)
}

// ScoreSnapshot returns a calibrated 0-100 AI Anomaly Score plus top-3 explainable reason codes.
func (m *CoreIForestModel) ScoreSnapshot(s FeatureSnapshotRecord) (calibrated int, raw float64, corridorZ float64, reasons []string) {
	if m == nil || len(m.Trees) == 0 {
		return 0, 0, 0, nil
	}
	vec := extractIForestVector(s)
	raw = m.rawScoreVec(vec)

	// Piecewise calibrated mapping: <=p90 -> 0..55, p90..p95 -> 55..72, p95..p99 -> 72..88, p99..p999+ -> 88..100
	var scoreF float64
	switch {
	case raw <= m.CalibP90:
		if m.CalibP90 > 0 {
			scoreF = 55.0 * (raw / m.CalibP90)
		}
	case raw <= m.CalibP95:
		scoreF = 55.0 + 17.0*((raw-m.CalibP90)/math.Max(1e-6, m.CalibP95-m.CalibP90))
	case raw <= m.CalibP99:
		scoreF = 72.0 + 16.0*((raw-m.CalibP95)/math.Max(1e-6, m.CalibP99-m.CalibP95))
	default:
		scoreF = 88.0 + 12.0*((raw-m.CalibP99)/math.Max(1e-6, m.CalibP999-m.CalibP99))
	}

	// Corridor robust Z-score boost for unusually large transfers on small corridors
	if cs, ok := m.CorridorStats[s.FromMember+"->"+s.ToMember]; ok && s.LogAmountLak > cs.Median {
		corridorZ = 0.6745 * (s.LogAmountLak - cs.Median) / cs.MAD
		if corridorZ >= 4.0 && s.AmountMinor >= 20_000_000*100 {
			scoreF += math.Min(10.0, (corridorZ-3.5)*2.5)
		}
	}

	// Fast z-score feature attribution + sparse-feature multivariate tail fusion
	// (prevents rare critical features like abuseFails/outflowRatio/novelty from being diluted in 256-row subsamples).
	type driver struct {
		idx int
		z   float64
	}
	drivers := make([]driver, 0, iForestNumFeatures)
	zSumSq := 0.0
	over3 := 0
	for f := 0; f < iForestNumFeatures; f++ {
		if f == 2 || !m.FeatureActive[f] { // skip raw hourLao and inactive features (prevents training-serving skew)
			continue
		}
		z := (vec[f] - m.FeatureMeans[f]) / m.FeatureStds[f]
		if z >= 2.5 {
			drivers = append(drivers, driver{idx: f, z: z})
			capped := math.Min(z, 10.0)
			zSumSq += capped * capped
			if z >= 3.5 {
				over3++
			}
		}
	}
	if over3 >= 3 {
		rmsZ := math.Sqrt(zSumSq / float64(len(drivers)))
		tailBoost := math.Min(45.0, rmsZ*3.8+float64(over3)*3.5)
		scoreF = math.Max(scoreF, 50.0+tailBoost)
	}
	if scoreF < 0 {
		scoreF = 0
	}
	if scoreF > 100 {
		scoreF = 100
	}
	calibrated = int(math.Round(scoreF))

	sort.Slice(drivers, func(i, j int) bool { return drivers[i].z > drivers[j].z })
	for i := 0; i < len(drivers) && i < 3; i++ {
		reasons = append(reasons, "ML_DRIVER_"+strings.ToUpper(iForestFeatureNames[drivers[i].idx]))
	}
	if corridorZ >= 4.0 {
		reasons = append(reasons, "ML_CORRIDOR_AMOUNT_Z_EXTREME")
	}
	return calibrated, raw, corridorZ, reasons
}

func SaveIForestModel(path string, m *CoreIForestModel) (string, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])

	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	gz := gzip.NewWriter(f)
	_, werr := gz.Write(raw)
	cerr := gz.Close()
	ferr := f.Close()
	if werr != nil || cerr != nil || ferr != nil {
		_ = os.Remove(tmp)
		if werr != nil {
			return "", werr
		}
		if cerr != nil {
			return "", cerr
		}
		return "", ferr
	}
	if err := backupModelFile(path); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return digest, nil
}

// backupModelFile preserves the last promoted model artifact as <path>.prev (mode 0600) for Phase 6.1 Auto-Rollback.
func backupModelFile(path string) error {
	if path == "" {
		return failure("CORE_MODEL_BACKUP_PATH_REQUIRED")
	}
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || len(raw) == 0 {
		return failure("CORE_MODEL_BACKUP_READ_FAILED")
	}
	if writeFileAtomic(path+".prev", raw, 0o600) != nil {
		return failure("CORE_MODEL_BACKUP_WRITE_FAILED")
	}
	return nil
}

// restoreModelBackup restores <path>.prev onto <path> atomically when Drift/Spike Safety Gate trips.
func restoreModelBackup(path, expectedContract string) bool {
	if path == "" {
		return false
	}
	prev := path + ".prev"
	raw, err := os.ReadFile(prev)
	if err != nil || len(raw) == 0 {
		return false
	}
	reader, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return false
	}
	var header struct {
		Contract string `json:"contract"`
	}
	decodeErr := json.NewDecoder(reader).Decode(&header)
	reader.Close()
	if decodeErr != nil || header.Contract != expectedContract {
		return false
	}
	// Decode the full expected model before replacing a readable serving artifact.
	switch expectedContract {
	case CoreSupervisedContract:
		if _, err := LoadSupervisedModel(prev); err != nil {
			return false
		}
	case CoreIForestContract:
		if _, err := LoadIForestModel(prev); err != nil {
			return false
		}
	default:
		return false
	}
	if writeFileAtomic(path, raw, 0o600) != nil {
		return false
	}
	written, err := os.ReadFile(path)
	return err == nil && bytes.Equal(raw, written)
}

func LoadIForestModel(path string) (*CoreIForestModel, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	return decodeIForestModel(json.NewDecoder(gz))
}

func decodeIForestModel(decoder *json.Decoder) (*CoreIForestModel, error) {
	var m CoreIForestModel
	if err := decoder.Decode(&m); err != nil {
		return nil, err
	}
	if m.Contract != CoreIForestContract || len(m.Trees) == 0 {
		return nil, failure("CORE_ML_MODEL_CONTRACT_INVALID")
	}
	return &m, nil
}

// ApplyIForestOverlay overlays calibrated Isolation Forest score (A002) onto Wave2Decision safely
// with strict precision gates so normal high-value transfers never cause false-positive bursts.
func (e *Wave2Evaluator) ApplyIForestOverlay(m *CoreIForestModel, ev Wave1Event, snap FeatureSnapshotRecord, dec Wave1Decision) (Wave1Decision, int) {
	if m == nil {
		return dec, 0
	}
	aiScore, _, corrZ, drivers := m.ScoreSnapshot(snap)
	if aiScore < 95 {
		return dec, aiScore
	}
	var sHash string
	if ev.FromMember != "" && ev.FromAccount != "" {
		sHash = EntityHash(ev.FromMember, ev.FromAccount)
	}
	if sHash != "" && e.w1.allowSenders[sHash] {
		return dec, aiScore
	}
	novelty := snap.IsNewRecipient + snap.IsNewCorridor + snap.IsUnusualHour
	extremeSolo := aiScore >= 99 && ev.AmountMinor >= 100_000_000*100 && corrZ >= 4.0 && novelty >= 2
	// Require either an existing deterministic risk signal (>= 50) OR extreme multi-factor 100M+ LAK outlier
	if dec.Score < 50 && !extremeSolo {
		return dec, aiScore
	}

	matchedSet := map[string]bool{}
	for _, id := range dec.MatchedRules {
		matchedSet[id] = true
	}
	reasons := append([]string{}, dec.ReasonCodes...)
	score := dec.Score
	if !matchedSet["A002"] {
		matchedSet["A002"] = true
		if extremeSolo {
			score += 100
		} else {
			score += 50
		}
		reasons = append(reasons, "A002_AI_ISOLATION_FOREST_ANOMALY")
		for _, d := range drivers {
			reasons = append(reasons, d)
		}
	}
	if score > 100 {
		score = 100
	}
	dec.Score = score
	dec.MatchedRules = make([]string, 0, len(matchedSet))
	for id := range matchedSet {
		dec.MatchedRules = append(dec.MatchedRules, id)
	}
	sort.Strings(dec.MatchedRules)
	dec.ReasonCodes = reasons

	if score == 100 && !dec.AlertEligible && !dec.CooldownSuppressed && sHash != "" {
		ts := ev.TxTime.In(wave1LaoZone).Unix()
		cdKey := "ML|" + sHash
		if prev, ok := e.lastAlertEpoch[cdKey]; ok && (ts-prev) < int64(e.policy.Wave1.EpisodeCooldownSeconds) {
			dec.CooldownSuppressed = true
		} else {
			e.lastAlertEpoch[cdKey] = ts
			dec.AlertEntityHash = sHash
			dec.AlertEligible = true
			dec.AlertAction = wave1AlertAction
		}
	}
	return dec, aiScore
}

// RunTrainAIModel executes offline Zero-PII training of the 128-tree Isolation Forest from feature JSONL files.
func RunTrainAIModel(featureDir, modelPath, summaryPath string) (CoreMLSummary, error) {
	var summary CoreMLSummary
	records, err := LoadFeatureSnapshotsFromDir(featureDir, 180000)
	if err != nil {
		return summary, failure("CORE_ML_FEATURES_UNAVAILABLE")
	}
	model, err := TrainIForestModel(records)
	if err != nil {
		return summary, err
	}
	digest, err := SaveIForestModel(modelPath, model)
	if err != nil {
		return summary, failure("CORE_ML_SAVE_FAILED")
	}
	historicalRows := 0
	for _, record := range records {
		if record.FeatureMethod == CoreHistoricalFeatureMethod {
			historicalRows++
		}
	}
	summary = CoreMLSummary{
		SelectionMethod:        "LATEST_EVENT_TIME_V1",
		SelectedRows:           len(records),
		SelectedHistoricalRows: historicalRows,
		Contract:               CoreMLSummaryContract,
		ModelVersion:           model.ModelVersion,
		ModelSHA256:            digest,
		TrainedAtUtc:           model.TrainedAtUtc,
		TrainingRows:           model.TrainingRows,
		NumTrees:               model.NumTrees,
		CorridorsLearned:       len(model.CorridorStats),
		CalibP95Raw:            math.Round(model.CalibP95*10000) / 10000,
		CalibP99Raw:            math.Round(model.CalibP99*10000) / 10000,
		CalibP999Raw:           math.Round(model.CalibP999*10000) / 10000,
		Ready:                  true,
	}
	if summaryPath != "" {
		if raw, merr := json.MarshalIndent(summary, "", "  "); merr == nil {
			_ = writeFileAtomic(summaryPath, raw, 0o600)
		}
	}
	return summary, nil
}
