package observations

import (
	"crypto/sha256"
	"encoding/hex"
	"time"
)

type senderTarget struct {
	SourceID     int64     `json:"sourceId"`
	SourceTxTime time.Time `json:"sourceTxTime"`
}

func (v *senderTarget) UnmarshalJSON(data []byte) error {
	type plain senderTarget
	return decodeClosed(data, (*plain)(v), true)
}

type senderQuery struct {
	SchemaVersion string         `json:"schemaVersion"`
	Configuration string         `json:"configuration"`
	InputSHA256   string         `json:"inputSha256"`
	DecisionAt    time.Time      `json:"decisionAt"`
	Coverage      string         `json:"coverage"`
	Targets       []senderTarget `json:"targets"`
}

type SenderRuleResult struct {
	ID                       string     `json:"id"`
	Implementation           string     `json:"implementation"`
	WindowSeconds            int        `json:"windowSeconds"`
	StartUTC                 *time.Time `json:"startUtc"`
	EndUTC                   *time.Time `json:"endUtc"`
	InputState               string     `json:"inputState"`
	FeatureState             string     `json:"featureState"`
	Coverage                 string     `json:"coverage"`
	PolicyState              string     `json:"policyState"`
	MatchState               string     `json:"matchState"`
	Reason                   string     `json:"reason"`
	SampleCount              *int       `json:"sampleCount"`
	Count                    *int       `json:"count"`
	MinTransactions          *int64     `json:"minTransactions"`
	SampleAtOrAboveThreshold *bool      `json:"sampleAtOrAboveThreshold"`
	SameTimestampExcluded    int        `json:"sameTimestampOtherKeysExcluded"`
}

type SenderTargetResult struct {
	TargetIndex int                `json:"targetIndex"`
	Sender      *Token             `json:"sender"`
	Rules       []SenderRuleResult `json:"rules"`
}

type SenderRuleBurden struct {
	ID                    string `json:"id"`
	EvaluatedTargets      int    `json:"evaluatedTargets"`
	SampleCountsAvailable int    `json:"sampleCountsAvailable"`
	SampleAtThreshold     int    `json:"sampleAtOrAboveThreshold"`
	CoveredFeatures       int    `json:"coveredFeatures"`
	Matches               int    `json:"matches"`
	NoMatches             int    `json:"noMatches"`
	Unavailable           int    `json:"unavailable"`
}

type SenderFrequencyReport struct {
	RetainedReview          *SenderRetainedReviewReport `json:"retainedReview,omitempty"`
	WindowEvidence          *SenderWindowVerification   `json:"windowEvidence,omitempty"`
	Contract                string                      `json:"contract"`
	Configuration           string                      `json:"configuration"`
	Mode                    string                      `json:"mode"`
	EvaluatedAt             time.Time                   `json:"evaluatedAt"`
	DecisionAt              time.Time                   `json:"decisionAt"`
	ExtractKnowledgeCutoff  time.Time                   `json:"extractKnowledgeCutoff"`
	DeclaredEventStart      time.Time                   `json:"declaredEventStart"`
	DeclaredEventEnd        time.Time                   `json:"declaredEventEnd"`
	CoverageAssertion       string                      `json:"coverageAssertion"`
	InputSHA256             string                      `json:"inputSha256"`
	SourceSchemaSHA256      string                      `json:"sourceSchemaSha256"`
	ProvenanceSHA256        string                      `json:"provenanceSha256"`
	View                    string                      `json:"view"`
	EvaluationBasis         string                      `json:"evaluationBasis"`
	EventClock              string                      `json:"eventClock"`
	CountBasis              string                      `json:"countBasis"`
	Identity                string                      `json:"identity"`
	PolicyState             string                      `json:"policyState"`
	PolicyVersion           string                      `json:"policyVersion"`
	PolicySHA256            string                      `json:"policySha256"`
	InputRevisions          int                         `json:"inputRevisions"`
	DuplicateRevisions      int                         `json:"duplicateRevisions"`
	FutureRevisionsExcluded int                         `json:"futureRevisionsExcluded"`
	ConflictingSourceKeys   int                         `json:"conflictingSourceKeys"`
	SelectedSourceKeys      int                         `json:"selectedSourceKeys"`
	MaxInputRevisions       int                         `json:"maxInputRevisions"`
	MaxTargets              int                         `json:"maxTargets"`
	Truncated               bool                        `json:"truncated"`
	Results                 []SenderTargetResult        `json:"results"`
	Burden                  []SenderRuleBurden          `json:"burden"`
	Limitations             []string                    `json:"limitations"`
	Score                   *int                        `json:"score"`
	ScoringEnabled          bool                        `json:"scoringEnabled"`
	DispatchEnabled         bool                        `json:"dispatchEnabled"`
	BlockingEnabled         bool                        `json:"blockingEnabled"`
	ProductionReady         bool                        `json:"productionReady"`
}

func senderEventTime(f SourceFacts) (time.Time, bool) {
	wall, err := parseWall(f.Payload.TxTime)
	u := wall.Add(-7 * time.Hour).UTC()
	return u, err == nil && u.Year() >= 1 && !u.After(f.KnownAt)
}

// EvaluateSenderFrequency performs bounded retrospective source-key analysis, never live payment decisions.
// shortcut: real coverage stays unverified, upgrade only with an independently verified receipt/history coverage contract.
func EvaluateSenderFrequency(data []byte, c *Configuration, request, policy []byte, now time.Time) (SenderFrequencyReport, error) {
	r := SenderFrequencyReport{Contract: SenderFrequencyContract, EvaluatedAt: now.UTC(), EventClock: senderEventClock,
		CountBasis: senderCountBasis, Identity: TokenContract, MaxInputRevisions: 1000, MaxTargets: 100,
		EvaluationBasis: "RETROSPECTIVE_POLICY_APPLIED_NOW_NOT_RECEIPT_VERIFIED_LIVE", Results: []SenderTargetResult{}, Burden: []SenderRuleBurden{},
		Limitations: []string{"DISTINCT_SOURCE_TRANSACTIONS_NOT_AUTHENTICATED_ATTEMPTS_OR_CONFIRMED_SUCCESS", "SAME_EVENT_TIME_OTHER_KEYS_EXCLUDED_CURRENT_ONCE",
			"REAL_HISTORY_COVERAGE_UNVERIFIED", "SAMPLE_COUNTS_NOT_GLOBAL_TOTALS_OR_PROVEN_LOWER_BOUNDS", "POLICY_VERSION_AND_DIGEST_JOINTLY_IDENTIFY_REVIEW_CANDIDATE",
			"LATE_REVISIONS_AFTER_DECISION_EXCLUDED_NOT_RETROACTIVELY_BACKFILLED", "MATCH_IS_PATTERN_CANDIDATE_NOT_CONFIRMED_FRAUD", "NO_SCORING_DISPATCH_BLOCKING"}}
	bad := failure("INVALID_SENDER_FREQUENCY_INPUT")
	if c == nil || !validWitness(c.id) || c.TokenContract != TokenContract || len(c.Keys) < 1 || len(c.Keys[0].secret) != 32 || len(data) == 0 || len(data) > 16*1024*1024 {
		return r, bad
	}
	digest := sha256.Sum256(data)
	r.InputSHA256 = hex.EncodeToString(digest[:])
	var q senderQuery
	if decodeClosed(request, &q, true) != nil || q.SchemaVersion != SenderFrequencyQueryContract || q.Configuration != c.id ||
		q.InputSHA256 != r.InputSHA256 || q.DecisionAt.IsZero() || q.DecisionAt.After(now) || len(q.Targets) < 1 || len(q.Targets) > 100 ||
		(q.Coverage != "UNVERIFIED" && q.Coverage != "COMPLETE_SYNTHETIC") {
		return r, bad
	}
	input, err := parseSourceHistory(data, c, nil, nil, now, q.DecisionAt)
	if err != nil {
		return r, err
	}
	h := input.Header
	if h.SourceSchemaSHA256 != producerDigest || q.DecisionAt.After(h.KnowledgeCutoff) ||
		(q.Coverage == "COMPLETE_SYNTHETIC" && (c.Mode != "SYNTHETIC" || h.View != "SOURCE_REVISIONS_AT_KNOWLEDGE_CUTOFF")) {
		return r, bad
	}
	r.Configuration, r.Mode, r.DecisionAt, r.View = c.id, c.Mode, q.DecisionAt.UTC(), h.View
	r.ExtractKnowledgeCutoff, r.DeclaredEventStart, r.DeclaredEventEnd = h.KnowledgeCutoff, h.Start, h.HoldoutEnd
	r.CoverageAssertion = q.Coverage
	r.SourceSchemaSHA256, r.ProvenanceSHA256 = h.SourceSchemaSHA256, h.ProvenanceSHA256
	r.InputRevisions, r.DuplicateRevisions = input.InputRevisions, input.DuplicateRevisions
	r.FutureRevisionsExcluded = input.FutureRevisionsExcluded
	selected, conflicts := selectRevisions(input.Facts, q.DecisionAt)
	r.SelectedSourceKeys, r.ConflictingSourceKeys = len(selected), conflicts
	p, state, policyDigest := parseSenderPolicy(policy, c, now)
	r.PolicyState, r.PolicySHA256 = state, policyDigest
	if p != nil {
		r.PolicyVersion = p.Version
	}
	keys := map[string]bool{}
	for index, target := range q.Targets {
		_, offset := target.SourceTxTime.Zone()
		key := sourceKey(SourceFacts{SourceID: target.SourceID, SourceTxTime: target.SourceTxTime})
		if target.SourceID < 1 || target.SourceTxTime.IsZero() || offset != 0 || keys[key] {
			return SenderFrequencyReport{}, bad
		}
		keys[key] = true
		var current *SourceFacts
		for i := range selected {
			if sourceKey(selected[i]) == key {
				current = &selected[i]
				break
			}
		}
		result := SenderTargetResult{TargetIndex: index, Rules: []SenderRuleResult{}}
		if current != nil && current.Payload.FromAccount != nil && *current.Payload.FromAccount != "" {
			result.Sender = &Token{Version: c.Keys[0].Version, Value: accountToken(c.Keys[0].secret, *current.Payload.FromMember, *current.Payload.FromAccount)}
		}
		for _, window := range senderWindows {
			v := SenderRuleResult{ID: window.ID, Implementation: SenderFrequencyContract, WindowSeconds: window.Seconds,
				InputState: "UNAVAILABLE", FeatureState: "UNAVAILABLE", Coverage: "UNVERIFIED", PolicyState: state, MatchState: "UNAVAILABLE", Reason: "CURRENT_SOURCE_NOT_KNOWN_OR_AMBIGUOUS"}
			if p != nil {
				for _, rule := range p.Rules {
					if rule.ID == window.ID {
						value := rule.MinTransactions
						v.MinTransactions = &value
					}
				}
			}
			if current != nil && result.Sender == nil {
				v.Reason = "CURRENT_SENDER_MISSING"
			} else if current != nil {
				end, valid := senderEventTime(*current)
				if !valid || end.After(q.DecisionAt) {
					v.Reason = "EVENT_CLOCK_AFTER_KNOWLEDGE_OR_INVALID"
				} else if end.Before(h.Start) || !end.Before(h.HoldoutEnd) {
					v.Reason = "CURRENT_OUTSIDE_DECLARED_EVENT_RANGE"
				} else {
					start := end.Add(-time.Duration(window.Seconds) * time.Second)
					v.StartUTC, v.EndUTC, v.InputState = &start, &end, "AVAILABLE"
					count, incomplete := 1, conflicts > 0
					for _, f := range selected {
						if sourceKey(f) == key || *f.Payload.FromMember != *current.Payload.FromMember {
							continue
						}
						t, valid := senderEventTime(f)
						if !valid {
							incomplete = true
							continue
						}
						if t.Before(start) || t.After(end) {
							continue
						}
						if f.Payload.FromAccount == nil || *f.Payload.FromAccount == "" {
							incomplete = true
							continue
						}
						if *f.Payload.FromAccount != *current.Payload.FromAccount {
							continue
						}
						if t.Equal(end) {
							v.SameTimestampExcluded++
						} else {
							count++
						}
					}
					v.SampleCount, v.FeatureState, v.Reason = &count, "SAMPLE_ONLY", "HISTORY_COVERAGE_UNVERIFIED"
					if start.Before(h.Start) {
						v.Coverage, v.Reason = "WARMING", "DECLARED_RANGE_DOES_NOT_COVER_WINDOW"
					} else if incomplete {
						v.InputState, v.Reason = "INCOMPLETE", "AMBIGUOUS_KEY_OR_MISSING_SENDER_OR_CLOCK"
					} else if q.Coverage == "COMPLETE_SYNTHETIC" {
						v.Coverage, v.FeatureState, v.Count, v.Reason = "COMPLETE_AS_KNOWN_SYNTHETIC", "AVAILABLE", &count, ""
					}
					if p != nil {
						allowed := false
						for _, member := range p.Members {
							allowed = allowed || member == *current.Payload.FromMember
						}
						if !allowed {
							v.PolicyState = "MEMBER_NOT_COVERED"
						} else {
							above := int64(count) >= *v.MinTransactions
							v.SampleAtOrAboveThreshold = &above
							if v.FeatureState == "AVAILABLE" {
								v.MatchState = "NO_MATCH"
								if above {
									v.MatchState = "MATCH"
								}
							}
						}
					}
				}
			}
			result.Rules = append(result.Rules, v)
		}
		r.Results = append(r.Results, result)
	}
	for _, window := range senderWindows {
		b := SenderRuleBurden{ID: window.ID, EvaluatedTargets: len(r.Results)}
		for _, result := range r.Results {
			for _, v := range result.Rules {
				if v.ID != b.ID {
					continue
				}
				if v.SampleCount != nil {
					b.SampleCountsAvailable++
				}
				if v.SampleAtOrAboveThreshold != nil && *v.SampleAtOrAboveThreshold {
					b.SampleAtThreshold++
				}
				if v.Count != nil {
					b.CoveredFeatures++
				}
				switch v.MatchState {
				case "MATCH":
					b.Matches++
				case "NO_MATCH":
					b.NoMatches++
				default:
					b.Unavailable++
				}
			}
		}
		r.Burden = append(r.Burden, b)
	}
	return r, nil
}
