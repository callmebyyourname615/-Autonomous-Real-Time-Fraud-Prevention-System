package observations

import (
	"sort"
	"time"
)

type coreReviewCounts struct {
	SelectedTransactions int      `json:"selectedTransactions"`
	ConfirmedFraud       int      `json:"confirmedFraudTransactions"`
	ConfirmedLegitimate  int      `json:"confirmedLegitimateTransactions"`
	Unknown              int      `json:"unknownTransactions"`
	UniqueFraudCases     int      `json:"uniqueFraudCases"`
	VerifiedPrecision    *float64 `json:"verifiedPrecision"`
	OutcomeCoverage      *float64 `json:"outcomeCoverage"`
}

type coreReviewComparison struct {
	ReferenceVersion string           `json:"referenceVersion"`
	Scope            string           `json:"scope"`
	DailyBudget      int              `json:"dailyBudget"`
	ValidationRows   int              `json:"validationRows"`
	DaysWithRows     int              `json:"daysWithRows"`
	KnownFraudCases  int              `json:"knownFraudCases"`
	Candidate        coreReviewCounts `json:"candidate"`
	Reference        coreReviewCounts `json:"reference"`
	GainedFraudCases int              `json:"gainedFraudCases"`
	LostFraudCases   int              `json:"lostFraudCases"`
	SharedFraudCases int              `json:"sharedFraudCases"`
}

func compareCoreReviewBudget(rows []coreTrainingReplayRow, times []time.Time, model *CoreSupervisedModel,
	start, end, freeze time.Time, budget int) *coreReviewComparison {
	report := &coreReviewComparison{Scope: "SYNTHETIC_END_OF_DAY_TRANSACTION_RANKING", DailyBudget: budget}
	days := map[string][]int{}
	knownCases := map[string]bool{}
	scores := make([]float64, len(rows))
	for i, row := range rows {
		if times[i].Before(start) || !times[i].Before(end) {
			continue
		}
		report.ValidationRows++
		day := times[i].In(wave1LaoZone).Format("2006-01-02")
		days[day] = append(days[day], i)
		scores[i] = model.predictRaw(extractIForestVector(row.Snapshot))
		if row.Outcome == "CONFIRMED_FRAUD" && !row.KnownAt.After(freeze) {
			knownCases[row.CaseID] = true
		}
	}
	report.DaysWithRows, report.KnownFraudCases = len(days), len(knownCases)
	candidateCases, referenceCases := map[string]bool{}, map[string]bool{}
	for _, indices := range days {
		sort.Slice(indices, func(i, j int) bool {
			a, b := indices[i], indices[j]
			if scores[a] == scores[b] {
				return rows[a].Snapshot.SourceID < rows[b].Snapshot.SourceID
			}
			return scores[a] > scores[b]
		})
		addCoreReviewSelections(&report.Candidate, candidateCases, rows, indices, freeze, budget)
		sort.Slice(indices, func(i, j int) bool {
			a, b := indices[i], indices[j]
			if *rows[a].ReferenceScore == *rows[b].ReferenceScore {
				return rows[a].Snapshot.SourceID < rows[b].Snapshot.SourceID
			}
			return *rows[a].ReferenceScore > *rows[b].ReferenceScore
		})
		addCoreReviewSelections(&report.Reference, referenceCases, rows, indices, freeze, budget)
	}
	for id := range candidateCases {
		if referenceCases[id] {
			report.SharedFraudCases++
		} else {
			report.GainedFraudCases++
		}
	}
	for id := range referenceCases {
		if !candidateCases[id] {
			report.LostFraudCases++
		}
	}
	report.Candidate.UniqueFraudCases = len(candidateCases)
	report.Reference.UniqueFraudCases = len(referenceCases)
	for _, counts := range []*coreReviewCounts{&report.Candidate, &report.Reference} {
		verified := counts.ConfirmedFraud + counts.ConfirmedLegitimate
		if verified > 0 {
			value := float64(counts.ConfirmedFraud) / float64(verified)
			counts.VerifiedPrecision = &value
		}
		if counts.SelectedTransactions > 0 {
			value := float64(verified) / float64(counts.SelectedTransactions)
			counts.OutcomeCoverage = &value
		}
	}
	return report
}

func addCoreReviewSelections(counts *coreReviewCounts, cases map[string]bool, rows []coreTrainingReplayRow,
	indices []int, freeze time.Time, budget int) {
	if len(indices) > budget {
		indices = indices[:budget]
	}
	for _, index := range indices {
		row := rows[index]
		counts.SelectedTransactions++
		switch {
		case row.Outcome == "UNKNOWN" || row.KnownAt.After(freeze):
			counts.Unknown++
		case row.Outcome == "CONFIRMED_FRAUD":
			counts.ConfirmedFraud++
			cases[row.CaseID] = true
		default:
			counts.ConfirmedLegitimate++
		}
	}
}
