package observations

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"time"
)

const (
	maxAlertReplayRows  = 10000
	maxAlertReplayInput = 8 << 20
	maxAlertReplayModel = 32 << 20
)

var syntheticAlertID = regexp.MustCompile(`^SIM-[A-Za-z0-9_-]{1,64}$`)

type coreAlertReplayEvent struct {
	SourceID      int64     `json:"sourceId"`
	TransactionAt time.Time `json:"transactionAt"`
	RequestAt     time.Time `json:"requestAt,omitempty"`
	ResponseAt    time.Time `json:"responseAt,omitempty"`
	FromMember    string    `json:"fromMember"`
	ToMember      string    `json:"toMember"`
	Sender        string    `json:"sender"`
	Receiver      string    `json:"receiver"`
	AmountMinor   int64     `json:"amountMinor"`
	Result        string    `json:"result"`
	ShouldRevert  bool      `json:"shouldRevert,omitempty"`
	CaseID        string    `json:"caseId,omitempty"`
	Expected      string    `json:"expected,omitempty"`
}

type coreAlertReplayDecision struct {
	ScoreBeforeA002    int      `json:"scoreBeforeA002"`
	ScoreAfterA002     int      `json:"scoreAfterA002"`
	IForestScore       int      `json:"iforestScore"`
	Score              int      `json:"score"`
	AlertEligible      bool     `json:"alertEligible"`
	CooldownSuppressed bool     `json:"cooldownSuppressed"`
	Reviewed           bool     `json:"reviewed"`
	MatchedRules       []string `json:"matchedRules"`
}

type coreAlertReplayRow struct {
	SourceID      int64                   `json:"sourceId"`
	TransactionAt time.Time               `json:"transactionAt"`
	CaseID        string                  `json:"caseId"`
	Expected      string                  `json:"expected"`
	Reference     coreAlertReplayDecision `json:"reference"`
	Candidate     coreAlertReplayDecision `json:"candidate"`
}

type coreAlertReplayMetrics struct {
	ModelSHA256            string           `json:"modelSha256"`
	AlertRows              int              `json:"alertRows"`
	CooldownRows           int              `json:"cooldownRows"`
	FirstAlertSeconds      map[string]int64 `json:"firstAlertSecondsByCase"`
	ReviewedRowsByOutcome  map[string]int   `json:"reviewedRowsBySyntheticOutcome"`
	ReviewedCasesByOutcome map[string]int   `json:"reviewedCasesBySyntheticOutcome"`
}

type CoreAlertReplayReport struct {
	Contract                 string                 `json:"contract"`
	Scope                    string                 `json:"scope"`
	InputSHA256              string                 `json:"inputSha256"`
	PolicySHA256             string                 `json:"policySha256"`
	EvaluationStart          time.Time              `json:"evaluationStart"`
	DailyReviewBudget        int                    `json:"dailyReviewBudget"`
	WarmupRows               int                    `json:"warmupRows"`
	EvaluationRows           int                    `json:"evaluationRows"`
	AlertAddedRows           int                    `json:"alertAddedRows"`
	AlertRemovedRows         int                    `json:"alertRemovedRows"`
	FirstAlertGainedCases    int                    `json:"firstAlertGainedCases"`
	FirstAlertLostCases      int                    `json:"firstAlertLostCases"`
	ScoreChangedRows         int                    `json:"scoreChangedRows"`
	Reference                coreAlertReplayMetrics `json:"reference"`
	Candidate                coreAlertReplayMetrics `json:"candidate"`
	Rows                     []coreAlertReplayRow   `json:"rows"`
	FraudAccuracyEstablished bool                   `json:"fraudAccuracyEstablished"`
}

func readAlertReplayArtifact(path string, limit int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, failure("CORE_ALERT_REPLAY_ARTIFACT_UNAVAILABLE")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, failure("CORE_ALERT_REPLAY_ARTIFACT_UNAVAILABLE")
	}
	defer file.Close()
	body, err := io.ReadAll(io.LimitReader(file, limit+1))
	end, statErr := file.Stat()
	if err != nil || statErr != nil || int64(len(body)) != info.Size() ||
		!os.SameFile(info, end) || end.Size() != info.Size() || !end.ModTime().Equal(info.ModTime()) {
		return nil, failure("CORE_ALERT_REPLAY_ARTIFACT_CHANGED")
	}
	return body, nil
}

func readAlertReplayModel(path string) (*CoreIForestModel, string, error) {
	body, err := readAlertReplayArtifact(path, maxAlertReplayModel)
	if err != nil {
		return nil, "", err
	}
	gz, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return nil, "", failure("CORE_ALERT_REPLAY_MODEL_INVALID")
	}
	defer gz.Close()
	raw, err := io.ReadAll(io.LimitReader(gz, maxAlertReplayModel+1))
	if err != nil || len(raw) > maxAlertReplayModel {
		return nil, "", failure("CORE_ALERT_REPLAY_MODEL_LIMIT_OR_READ_FAILED")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	model, err := decodeIForestModel(decoder)
	if err != nil || decoder.Decode(new(any)) != io.EOF ||
		model.SampleSize < 32 || model.SampleSize > iForestSampleSize || model.TrainingRows < model.SampleSize ||
		model.NumTrees != len(model.Trees) || model.NumTrees > iForestNumTrees ||
		model.CalibP90 <= 0 || model.CalibP90 > model.CalibP95 || model.CalibP95 > model.CalibP99 ||
		model.CalibP99 > model.CalibP999 || model.CalibP999 > 2 {
		return nil, "", failure("CORE_ALERT_REPLAY_MODEL_INVALID")
	}
	for i, active := range model.FeatureActive {
		if active && model.FeatureStds[i] <= 0 {
			return nil, "", failure("CORE_ALERT_REPLAY_MODEL_INVALID")
		}
	}
	for _, group := range []map[string]CorridorStats{model.CorridorStats, model.CorridorSlotStats} {
		for _, stat := range group {
			if stat.Count <= 0 || stat.MAD <= 0 {
				return nil, "", failure("CORE_ALERT_REPLAY_MODEL_INVALID")
			}
		}
	}
	for _, tree := range model.Trees {
		if len(tree) == 0 || len(tree) > 2*model.SampleSize-1 {
			return nil, "", failure("CORE_ALERT_REPLAY_MODEL_INVALID")
		}
		for i, node := range tree {
			// The trainer writes children after their parent. Forward edges bound every traversal.
			if node.Size <= 0 || node.Size > model.SampleSize ||
				(node.Left != -1 && (node.Feature < 0 || node.Feature >= iForestNumFeatures ||
					node.Left <= i || node.Left >= len(tree) || node.Right <= i || node.Right >= len(tree))) {
				return nil, "", failure("CORE_ALERT_REPLAY_MODEL_INVALID")
			}
		}
	}
	sum := sha256.Sum256(raw)
	return model, hex.EncodeToString(sum[:]), nil
}

type coreAlertReplayArm struct {
	evaluator   wave2TransferEvaluator
	learner     *onlineLearner
	model       *CoreIForestModel
	metrics     coreAlertReplayMetrics
	dailyCounts map[string]int
	seenCases   map[string]bool
	lastAt      time.Time
}

func newCoreAlertReplayArm(policy *Wave2Policy, model *CoreIForestModel, digest string) coreAlertReplayArm {
	eval := NewWave2Evaluator(policy)
	eval.EnableAllMembers(nil)
	return coreAlertReplayArm{
		evaluator: wave2TransferEvaluator{wave2: eval, sharp: NewAdvancedSharpDetector(), tactical: NewTacticalEnsembleDetector()},
		learner:   eval.EnableOnlineLearning(0), model: model,
		metrics: coreAlertReplayMetrics{
			ModelSHA256: digest, FirstAlertSeconds: map[string]int64{},
			ReviewedRowsByOutcome:  map[string]int{"REVIEW": 0, "ROUTINE": 0, "UNKNOWN": 0},
			ReviewedCasesByOutcome: map[string]int{"REVIEW": 0, "ROUTINE": 0, "UNKNOWN": 0},
		},
		dailyCounts: map[string]int{}, seenCases: map[string]bool{},
	}
}

func (a *coreAlertReplayArm) evaluate(row coreAlertReplayEvent, firstAt time.Time, budget int) coreAlertReplayDecision {
	local := row.TransactionAt.In(wave1LaoZone)
	day := local.Format(time.DateOnly)
	if !a.lastAt.IsZero() && day != a.lastAt.In(wave1LaoZone).Format(time.DateOnly) {
		cutoff := a.lastAt.Unix() - 3600
		a.evaluator.wave2.Prune(cutoff)
		a.evaluator.sharp.Prune(cutoff)
		a.evaluator.tactical.Prune(cutoff)
	}
	a.lastAt = row.TransactionAt
	event := Wave2Event{
		Wave1Event: Wave1Event{
			SourceID: strconv.FormatInt(row.SourceID, 10), TxTime: row.TransactionAt,
			FromMember: row.FromMember, FromAccount: row.Sender, ToMember: row.ToMember, ToAccount: row.Receiver,
			Currency: "LAK", Result: row.Result, AmountMinor: row.AmountMinor, ShouldRevert: row.ShouldRevert,
		},
		RequestTimeParsed: row.RequestAt, ResponseTimeParsed: row.ResponseAt,
	}
	if !row.RequestAt.IsZero() {
		event.RequestTime = row.RequestAt.In(wave1LaoZone).Format("2006-01-02 15:04:05.999999999")
	}
	result := a.evaluator.evaluate(event, row.SourceID, local.Format("2006-01-02 15:04:05.999999999"), false, wave2TransferInputs{iforest: a.model})
	a.evaluator.wave2.LearnOnlineEvent(a.learner, event.Wave1Event)
	decision := coreAlertReplayDecision{
		ScoreBeforeA002: result.beforeIForestScore, ScoreAfterA002: result.afterIForestScore,
		IForestScore: result.iforestScore, Score: result.decision.Score,
		AlertEligible: result.decision.AlertEligible, CooldownSuppressed: result.decision.CooldownSuppressed,
		MatchedRules: result.decision.MatchedRules,
	}
	if firstAt.IsZero() {
		return decision
	}
	if decision.CooldownSuppressed {
		a.metrics.CooldownRows++
	}
	if decision.AlertEligible {
		a.metrics.AlertRows++
		if _, seen := a.metrics.FirstAlertSeconds[row.CaseID]; !seen {
			a.metrics.FirstAlertSeconds[row.CaseID] = int64(row.TransactionAt.Sub(firstAt) / time.Second)
		}
		if a.dailyCounts[day] < budget {
			a.dailyCounts[day]++
			decision.Reviewed = true
			a.metrics.ReviewedRowsByOutcome[row.Expected]++
			if !a.seenCases[row.CaseID] {
				a.seenCases[row.CaseID] = true
				a.metrics.ReviewedCasesByOutcome[row.Expected]++
			}
		}
	}
	return decision
}

// ReplayCoreAlerts compares two anomaly models on the same synthetic, chronological Wave 1+2 stream.
func ReplayCoreAlerts(input io.Reader, policyPath, referencePath, candidatePath string) (CoreAlertReplayReport, error) {
	var report CoreAlertReplayReport
	body, err := io.ReadAll(io.LimitReader(input, maxAlertReplayInput+1))
	if err != nil || len(body) > maxAlertReplayInput {
		return report, failure("CORE_ALERT_REPLAY_INPUT_LIMIT_OR_READ_FAILED")
	}
	var batch struct {
		Mode              string                 `json:"mode"`
		EvaluationStart   time.Time              `json:"evaluationStart"`
		DailyReviewBudget int                    `json:"dailyReviewBudget"`
		Rows              []coreAlertReplayEvent `json:"rows"`
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&batch) != nil || decoder.Decode(new(any)) != io.EOF || batch.Mode != "SYNTHETIC" ||
		batch.EvaluationStart.IsZero() || batch.DailyReviewBudget < 1 || batch.DailyReviewBudget > maxAlertReplayRows ||
		len(batch.Rows) == 0 || len(batch.Rows) > maxAlertReplayRows {
		return report, failure("CORE_ALERT_REPLAY_INVALID_BATCH")
	}
	sort.Slice(batch.Rows, func(i, j int) bool {
		a, b := batch.Rows[i], batch.Rows[j]
		if a.TransactionAt.Equal(b.TransactionAt) {
			return a.SourceID < b.SourceID
		}
		return a.TransactionAt.Before(b.TransactionAt)
	})
	firstByCase := map[string]coreAlertReplayEvent{}
	seen := make(map[int64]bool, len(batch.Rows))
	for _, row := range batch.Rows {
		if row.SourceID <= 0 || seen[row.SourceID] || row.TransactionAt.Year() < 2000 || row.TransactionAt.Year() > 2100 ||
			!namePattern.MatchString(row.FromMember) || !namePattern.MatchString(row.ToMember) || row.FromMember == row.ToMember ||
			!syntheticAlertID.MatchString(row.Sender) || !syntheticAlertID.MatchString(row.Receiver) ||
			row.AmountMinor <= 0 || row.AmountMinor > 10_000_000_000*100 || (row.Result != "OK" && row.Result != "FAILED") ||
			row.RequestAt.IsZero() != row.ResponseAt.IsZero() || row.ResponseAt.Before(row.RequestAt) || row.ResponseAt.After(row.TransactionAt) {
			return report, failure("CORE_ALERT_REPLAY_INVALID_ROW")
		}
		seen[row.SourceID] = true
		if row.TransactionAt.Before(batch.EvaluationStart) {
			if row.CaseID != "" || row.Expected != "" {
				return report, failure("CORE_ALERT_REPLAY_WARMUP_LABEL_PRESENT")
			}
			report.WarmupRows++
			continue
		}
		if !syntheticAlertID.MatchString(row.CaseID) ||
			(row.Expected != "REVIEW" && row.Expected != "ROUTINE" && row.Expected != "UNKNOWN") {
			return report, failure("CORE_ALERT_REPLAY_INVALID_CASE")
		}
		first, exists := firstByCase[row.CaseID]
		if exists && first.Expected != row.Expected {
			return report, failure("CORE_ALERT_REPLAY_CASE_OUTCOME_CONFLICT")
		}
		if !exists {
			firstByCase[row.CaseID] = row
		}
	}
	if report.WarmupRows == len(batch.Rows) {
		return report, failure("CORE_ALERT_REPLAY_NO_EVALUATION_ROWS")
	}
	policyBytes, err := readAlertReplayArtifact(policyPath, 65536)
	if err != nil {
		return report, err
	}
	policy, policyHash, err := ParseWave2Policy(policyBytes)
	if err != nil {
		return report, err
	}
	reference, referenceHash, err := readAlertReplayModel(referencePath)
	if err != nil {
		return report, err
	}
	candidate, candidateHash, err := readAlertReplayModel(candidatePath)
	if err != nil {
		return report, err
	}
	ref := newCoreAlertReplayArm(policy, reference, referenceHash)
	cand := newCoreAlertReplayArm(policy, candidate, candidateHash)
	sum := sha256.Sum256(body)
	report.Contract = "lmps-core-alert-replay-v1"
	report.Scope = "SYNTHETIC_WAVE1_2_TRANSFER_IN_MEMORY"
	report.PolicySHA256 = policyHash
	report.InputSHA256 = hex.EncodeToString(sum[:])
	report.EvaluationStart = batch.EvaluationStart.UTC()
	report.DailyReviewBudget = batch.DailyReviewBudget
	report.EvaluationRows = len(batch.Rows) - report.WarmupRows
	report.Rows = make([]coreAlertReplayRow, 0, report.EvaluationRows)
	for _, row := range batch.Rows {
		if !ref.evaluator.wave2.w1.memberSet[row.FromMember] || !ref.evaluator.wave2.w1.memberSet[row.ToMember] {
			return CoreAlertReplayReport{}, failure("CORE_ALERT_REPLAY_MEMBER_OUTSIDE_POLICY")
		}
		firstAt := firstByCase[row.CaseID].TransactionAt
		a := ref.evaluate(row, firstAt, batch.DailyReviewBudget)
		b := cand.evaluate(row, firstAt, batch.DailyReviewBudget)
		if firstAt.IsZero() {
			continue
		}
		report.Rows = append(report.Rows, coreAlertReplayRow{
			SourceID: row.SourceID, TransactionAt: row.TransactionAt.UTC(), CaseID: row.CaseID,
			Expected: row.Expected, Reference: a, Candidate: b,
		})
		if b.AlertEligible && !a.AlertEligible {
			report.AlertAddedRows++
		}
		if a.AlertEligible && !b.AlertEligible {
			report.AlertRemovedRows++
		}
		if a.Score != b.Score {
			report.ScoreChangedRows++
		}
	}
	report.Reference, report.Candidate = ref.metrics, cand.metrics
	for caseID := range firstByCase {
		_, a := ref.metrics.FirstAlertSeconds[caseID]
		_, b := cand.metrics.FirstAlertSeconds[caseID]
		if b && !a {
			report.FirstAlertGainedCases++
		}
		if a && !b {
			report.FirstAlertLostCases++
		}
	}
	return report, nil
}
