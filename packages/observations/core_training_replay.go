package observations

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	"sort"
	"strings"
	"time"
)

type coreTrainingReplayRow struct {
	Snapshot       FeatureSnapshotRecord `json:"snapshot"`
	CaseID         string                `json:"caseId"`
	Outcome        string                `json:"outcome"`
	KnownAt        time.Time             `json:"knownAt"`
	ReferenceScore *float64              `json:"referenceScore,omitempty"`
}

type CoreTrainingReplayReport struct {
	Audit            *coreTrainingReplayAudit `json:"audit,omitempty"`
	ReviewComparison *coreReviewComparison    `json:"reviewComparison,omitempty"`
	Mode             string                   `json:"mode"`
	Status           string                   `json:"status"`
	TrainFraud       int                      `json:"trainFraud"`
	TrainLegitimate  int                      `json:"trainLegitimate"`
	ValidationFraud  int                      `json:"validationFraud"`
	ValidationLegit  int                      `json:"validationLegitimate"`
	Unknown          int                      `json:"unknown"`
	OutsideWindows   int                      `json:"outsideWindows"`
	LateOutcomes     int                      `json:"lateOutcomes"`
	CaseOverlap      int                      `json:"caseOverlap"`
	ValidationAUC    *float64                 `json:"validationAuc"`
	ValidationFPRate *float64                 `json:"validationFpRateAt085"`
}

type coreTrainingReplayAudit struct {
	Contract                 string         `json:"contract"`
	DataKind                 string         `json:"dataKind"`
	InputSHA256              string         `json:"inputSha256"`
	InputBytes               int            `json:"inputBytes"`
	RowsRead                 int            `json:"rowsRead"`
	TrainStartUTC            string         `json:"trainStartUtc"`
	TrainEndUTC              string         `json:"trainEndUtc"`
	ValidationStartUTC       string         `json:"validationStartUtc"`
	ValidationEndUTC         string         `json:"validationEndUtc"`
	FreezeAtUTC              string         `json:"freezeAtUtc"`
	EventClock               string         `json:"eventClock"`
	FeatureContract          string         `json:"featureContract"`
	FeatureMethodCounts      map[string]int `json:"featureMethodCounts"`
	FeaturePointInTime       string         `json:"featurePointInTime"`
	ReferenceScores          string         `json:"referenceScores"`
	CandidateKind            string         `json:"candidateKind"`
	TrainingOrder            string         `json:"trainingOrder"`
	CaseOverlapPolicy        string         `json:"caseOverlapPolicy"`
	MetricBasis              string         `json:"metricBasis"`
	ActivationAllowed        bool           `json:"activationAllowed"`
	FraudAccuracyEstablished bool           `json:"fraudAccuracyEstablished"`
	Limitations              []string       `json:"limitations"`
}

// ReplayCoreTraining fits the existing classifier in memory and emits aggregate diagnostics.
func ReplayCoreTraining(input io.Reader) (CoreTrainingReplayReport, error) {
	const maxBytes = 8 << 20
	var report CoreTrainingReplayReport
	body, err := io.ReadAll(io.LimitReader(input, maxBytes+1))
	if err != nil || len(body) > maxBytes {
		return report, failure("CORE_TRAINING_INPUT_LIMIT_OR_READ_FAILED")
	}
	var batch struct {
		Mode              string                  `json:"mode"`
		ReferenceVersion  string                  `json:"referenceVersion,omitempty"`
		DailyReviewBudget int                     `json:"dailyReviewBudget,omitempty"`
		TrainStart        time.Time               `json:"trainStart"`
		TrainEnd          time.Time               `json:"trainEnd"`
		ValidationStart   time.Time               `json:"validationStart"`
		ValidationEnd     time.Time               `json:"validationEnd"`
		Freeze            time.Time               `json:"freeze"`
		Rows              []coreTrainingReplayRow `json:"rows"`
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if d.Decode(&batch) != nil || d.Decode(new(any)) != io.EOF ||
		batch.Mode != "SYNTHETIC" || len(batch.Rows) > 10000 ||
		batch.DailyReviewBudget < 0 || batch.DailyReviewBudget > 10000 ||
		batch.TrainStart.IsZero() || !batch.TrainStart.Before(batch.TrainEnd) ||
		!batch.TrainEnd.Before(batch.ValidationStart) || !batch.ValidationStart.Before(batch.ValidationEnd) ||
		!batch.ValidationEnd.Before(batch.Freeze) {
		return report, failure("CORE_TRAINING_INVALID_BATCH")
	}

	inputDigest := sha256.Sum256(body)
	// Canonical ordering also makes equal-time training rows reproducible.
	sort.Slice(batch.Rows, func(i, j int) bool { return batch.Rows[i].Snapshot.SourceID < batch.Rows[j].Snapshot.SourceID })
	if batch.DailyReviewBudget > 0 && (strings.TrimSpace(batch.ReferenceVersion) == "" ||
		len(batch.ReferenceVersion) > 128 || strings.TrimSpace(batch.ReferenceVersion) != batch.ReferenceVersion) {
		return report, failure("CORE_TRAINING_REFERENCE_VERSION_REQUIRED")
	}
	report.Mode = batch.Mode
	report.Status = "INSUFFICIENT_LABELS"
	seen := make(map[int64]struct{}, len(batch.Rows))
	validationCases := make(map[string]struct{})
	eventTimes := make([]time.Time, len(batch.Rows))
	methodCounts := map[string]int{"current": 0, "missing": 0, "other": 0}
	for i, row := range batch.Rows {
		at, ok := parseLaoWallTime(row.Snapshot.TxTimeLao)
		caseID := strings.TrimSpace(row.CaseID)
		if !ok || row.Snapshot.Contract != CoreFeatureSnapContract || row.Snapshot.SourceID <= 0 ||
			caseID != row.CaseID || len(caseID) > 128 ||
			(row.Outcome != "UNKNOWN" && (caseID == "" || row.KnownAt.IsZero() || row.KnownAt.Before(at))) {
			return report, failure("CORE_TRAINING_INVALID_ROW")
		}
		if _, duplicate := seen[row.Snapshot.SourceID]; duplicate {
			return report, failure("CORE_TRAINING_DUPLICATE_SOURCE_ID")
		}
		seen[row.Snapshot.SourceID] = struct{}{}
		switch row.Outcome {
		case "CONFIRMED_FRAUD", "CONFIRMED_LEGITIMATE", "UNKNOWN":
		default:
			return report, failure("CORE_TRAINING_INVALID_OUTCOME")
		}
		for _, v := range extractIForestVector(row.Snapshot) {
			if math.IsNaN(v) || math.Abs(v) > 1e140 {
				return report, failure("CORE_TRAINING_INVALID_VECTOR")
			}
		}
		if batch.DailyReviewBudget > 0 && !at.Before(batch.ValidationStart) && at.Before(batch.ValidationEnd) {
			if row.ReferenceScore == nil || math.IsNaN(*row.ReferenceScore) || math.IsInf(*row.ReferenceScore, 0) ||
				*row.ReferenceScore < 0 || *row.ReferenceScore > 100 {
				return report, failure("CORE_TRAINING_REFERENCE_SCORE_REQUIRED")
			}
		}
		switch row.Snapshot.FeatureMethod {
		case CoreHistoricalFeatureMethod:
			methodCounts["current"]++
		case "":
			methodCounts["missing"]++
		default:
			methodCounts["other"]++
		}
		eventTimes[i] = at
		if caseID != "" && !at.Before(batch.ValidationStart) && at.Before(batch.ValidationEnd) {
			validationCases[caseID] = struct{}{}
		}
	}

	referenceScores, referenceLimit := "NOT_REQUESTED", "REFERENCE_COMPARISON_NOT_REQUESTED"
	if batch.DailyReviewBudget > 0 {
		referenceScores, referenceLimit = "CALLER_SUPPLIED_SYNTHETIC", "REFERENCE_SCORES_CALLER_SUPPLIED"
	}
	report.Audit = &coreTrainingReplayAudit{
		Contract:                 "lmps-core-training-replay-audit-v1",
		DataKind:                 batch.Mode,
		InputSHA256:              hex.EncodeToString(inputDigest[:]),
		InputBytes:               len(body),
		RowsRead:                 len(batch.Rows),
		TrainStartUTC:            batch.TrainStart.UTC().Format(time.RFC3339Nano),
		TrainEndUTC:              batch.TrainEnd.UTC().Format(time.RFC3339Nano),
		ValidationStartUTC:       batch.ValidationStart.UTC().Format(time.RFC3339Nano),
		ValidationEndUTC:         batch.ValidationEnd.UTC().Format(time.RFC3339Nano),
		FreezeAtUTC:              batch.Freeze.UTC().Format(time.RFC3339Nano),
		EventClock:               "TX_TIME_LAO_ASIA_VIENTIANE_V1",
		FeatureContract:          CoreFeatureSnapContract,
		FeatureMethodCounts:      methodCounts,
		FeaturePointInTime:       "UNVERIFIED",
		ReferenceScores:          referenceScores,
		CandidateKind:            "IN_MEMORY_RETRAINED_SUPERVISED",
		TrainingOrder:            "EVENT_TIME_THEN_SOURCE_ID",
		CaseOverlapPolicy:        "EXCLUDE_TRAIN_CASES_SEEN_IN_VALIDATION",
		MetricBasis:              "SYNTHETIC_BATCH_OUTCOMES_ONLY",
		ActivationAllowed:        false,
		FraudAccuracyEstablished: false,
		Limitations: []string{
			"FRAUD_ACCURACY_NOT_ESTABLISHED", "INPUT_FEATURE_LINEAGE_UNVERIFIED",
			"NO_DEPLOYED_CORE_COMPARISON", referenceLimit, "SYNTHETIC_OUTCOMES_ONLY",
		},
	}

	var train, validation []labeledSample
	for i, row := range batch.Rows {
		at := eventTimes[i]
		inTrain := !at.Before(batch.TrainStart) && at.Before(batch.TrainEnd)
		inValidation := !at.Before(batch.ValidationStart) && at.Before(batch.ValidationEnd)
		switch {
		case row.Outcome == "UNKNOWN":
			report.Unknown++
			continue
		case !inTrain && !inValidation:
			report.OutsideWindows++
			continue
		case (inTrain && row.KnownAt.After(batch.ValidationStart)) ||
			(inValidation && row.KnownAt.After(batch.Freeze)):
			report.LateOutcomes++
			continue
		}
		if inTrain {
			if _, overlaps := validationCases[row.CaseID]; overlaps {
				report.CaseOverlap++
				continue
			}
		}

		sample := labeledSample{vec: extractIForestVector(row.Snapshot), weight: 1,
			ts: at.UTC().Format("2006-01-02T15:04:05.000000000Z")}
		if row.Outcome == "CONFIRMED_FRAUD" {
			sample.y = 1
		}
		if inTrain {
			train = append(train, sample)
			report.TrainFraud += sample.y
			report.TrainLegitimate += 1 - sample.y
		} else {
			validation = append(validation, sample)
			report.ValidationFraud += sample.y
			report.ValidationLegit += 1 - sample.y
		}
	}
	if report.TrainFraud < 4 || report.TrainLegitimate < 50 || report.ValidationFraud < 2 || report.ValidationLegit < 1 {
		return report, nil
	}
	sort.SliceStable(train, func(i, j int) bool { return train[i].ts < train[j].ts })
	var model CoreSupervisedModel
	fitCoreSupervised(&model, train, report.TrainFraud, report.TrainLegitimate)
	auc, fp := evaluateCoreSupervised(&model, validation)
	report.Status = "SYNTHETIC_VALIDATION_COMPLETE"
	report.ValidationAUC, report.ValidationFPRate = &auc, &fp
	if batch.DailyReviewBudget > 0 {
		report.ReviewComparison = compareCoreReviewBudget(batch.Rows, eventTimes, &model,
			batch.ValidationStart, batch.ValidationEnd, batch.Freeze, batch.DailyReviewBudget)
		report.ReviewComparison.ReferenceVersion = batch.ReferenceVersion
	}
	return report, nil
}
