package observations

import (
	"bytes"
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
	ReviewComparison *coreReviewComparison `json:"reviewComparison,omitempty"`
	Mode             string                `json:"mode"`
	Status           string                `json:"status"`
	TrainFraud       int                   `json:"trainFraud"`
	TrainLegitimate  int                   `json:"trainLegitimate"`
	ValidationFraud  int                   `json:"validationFraud"`
	ValidationLegit  int                   `json:"validationLegitimate"`
	Unknown          int                   `json:"unknown"`
	OutsideWindows   int                   `json:"outsideWindows"`
	LateOutcomes     int                   `json:"lateOutcomes"`
	CaseOverlap      int                   `json:"caseOverlap"`
	ValidationAUC    *float64              `json:"validationAuc"`
	ValidationFPRate *float64              `json:"validationFpRateAt085"`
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
		eventTimes[i] = at
		if caseID != "" && !at.Before(batch.ValidationStart) && at.Before(batch.ValidationEnd) {
			validationCases[caseID] = struct{}{}
		}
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
