package observations

import (
	"encoding/json"
	"time"
)

const SenderRetainedReviewContract = "lmps-r002-r014-retained-review-v1"
const senderRetainedReviewBasis = "AUTHENTICATED_RETAINED_SNAPSHOT_CURRENT_APPROVED_MEMBER_PAIRS_NOT_FULL_SOURCE"

type SenderRetainedComparison struct {
	ReviewID           string     `json:"reviewId"`
	TargetIndex        int        `json:"targetIndex"`
	SourceID           int64      `json:"sourceId"`
	SourceTxTime       time.Time  `json:"sourceTxTime"`
	Sender             *Token     `json:"sender"`
	RuleID             string     `json:"ruleId"`
	WindowSeconds      int        `json:"windowSeconds"`
	StartUTC           *time.Time `json:"startUtc"`
	EndUTC             *time.Time `json:"endUtc"`
	State              string     `json:"state"`
	Reason             string     `json:"reason"`
	DataBasis          string     `json:"dataBasis"`
	PolicyState        string     `json:"policyState"`
	RetainedQueryCount *int       `json:"retainedQueryCount"`
	MinTransactions    *int64     `json:"minTransactions"`
}

type SenderRetainedReviewReport struct {
	Contract               string                     `json:"contract"`
	Configuration          string                     `json:"configuration"`
	InputSHA256            string                     `json:"inputSha256"`
	ProvenanceSHA256       string                     `json:"provenanceSha256"`
	EvidenceSHA256         string                     `json:"evidenceSha256"`
	PlanSHA256             string                     `json:"planSha256"`
	DecisionAt             time.Time                  `json:"decisionAt"`
	EvaluatedAt            time.Time                  `json:"evaluatedAt"`
	KnowledgeCutoff        time.Time                  `json:"knowledgeCutoff"`
	SnapshotAt             *time.Time                 `json:"snapshotAt"`
	EventClock             string                     `json:"eventClock"`
	Identity               string                     `json:"identity"`
	CountBasis             string                     `json:"countBasis"`
	CollectorAuthenticated bool                       `json:"collectorAuthenticated"`
	RetainedQueryComplete  bool                       `json:"retainedQueryComplete"`
	PolicyState            string                     `json:"policyState"`
	PolicyVersion          string                     `json:"policyVersion"`
	PolicySHA256           string                     `json:"policySha256"`
	PolicyInputSHA256      string                     `json:"policyInputSha256"`
	Comparisons            []SenderRetainedComparison `json:"comparisons"`
	Limitations            []string                   `json:"limitations"`
	NoFraudConclusion      bool                       `json:"noFraudConclusion"`
}

// Only the existing verified retained-query counts are compared; the original detector results stay intact.
func senderRetainedReview(c *Configuration, request, policy []byte, r SenderFrequencyReport, now time.Time) (*SenderRetainedReviewReport, error) {
	var q senderQuery
	if len(policy) > 65536 || decodeClosed(request, &q, true) != nil || len(q.Targets) != len(r.Results) {
		return nil, failure("SENDER_RETAINED_REVIEW_BINDING_INVALID")
	}
	p, _, _ := parseSenderPolicy(policy, c, now)
	v := &SenderRetainedReviewReport{Contract: SenderRetainedReviewContract, Configuration: r.Configuration,
		InputSHA256: r.InputSHA256, ProvenanceSHA256: r.ProvenanceSHA256, DecisionAt: r.DecisionAt, EvaluatedAt: r.EvaluatedAt,
		KnowledgeCutoff: r.ExtractKnowledgeCutoff, EventClock: r.EventClock, Identity: r.Identity, CountBasis: r.CountBasis,
		PolicyState: r.PolicyState, PolicyVersion: r.PolicyVersion, PolicySHA256: r.PolicySHA256,
		Comparisons: []SenderRetainedComparison{}, Limitations: append([]string{}, r.Limitations...)}
	v.Limitations = append(v.Limitations, "RETAINED_REVIEW_ONLY_NOT_FULL_SOURCE_OR_LIVE_KNOWLEDGE", "BELOW_CANDIDATE_THRESHOLD_IS_NOT_NO_FRAUD",
		"CANDIDATE_POLICY_NOT_PRODUCTION_APPROVED", "REPLAY_ID_IS_CONTENT_IDENTITY_NOT_AUTHENTICATION_OR_CASE_ID")
	if len(policy) > 0 {
		v.PolicyInputSHA256 = senderCaptureHash(policy)
	}
	if w := r.WindowEvidence; w != nil {
		v.CollectorAuthenticated, v.RetainedQueryComplete = w.CollectorAuthenticated, w.RetainedQueryComplete
		v.EvidenceSHA256, v.PlanSHA256 = w.EvidenceSHA256, w.PlanSHA256
		snapshot := w.SnapshotAt.UTC()
		v.SnapshotAt = &snapshot
		v.Limitations = append(v.Limitations, w.MissingWitnesses...)
	}
	for index, target := range r.Results {
		for _, rule := range target.Rules {
			comparison := SenderRetainedComparison{TargetIndex: index, SourceID: q.Targets[index].SourceID,
				SourceTxTime: q.Targets[index].SourceTxTime.UTC(), Sender: target.Sender,
				RuleID: rule.ID, WindowSeconds: rule.WindowSeconds, StartUTC: rule.StartUTC, EndUTC: rule.EndUTC,
				State: "UNAVAILABLE", Reason: "AUTHENTICATED_COMPLETE_RETAINED_QUERY_REQUIRED", DataBasis: "UNAVAILABLE",
				PolicyState: rule.PolicyState, MinTransactions: rule.MinTransactions}
			if r.WindowEvidence != nil {
				comparison.Reason = "RETAINED_QUERY_INCOMPLETE"
				if v.RetainedQueryComplete {
					comparison.Reason = "CURRENT_INPUT_UNSUPPORTED_OR_RETAINED_RULE_COUNT_UNAVAILABLE"
				}
			}
			if v.CollectorAuthenticated && v.RetainedQueryComplete && rule.InputState == "AVAILABLE" && target.Sender != nil {
				for _, count := range r.WindowEvidence.Rules {
					if count.ID == rule.ID && count.RetainedQueryCount != nil {
						comparison.RetainedQueryCount = count.RetainedQueryCount
						comparison.DataBasis = senderRetainedReviewBasis
					}
				}
			}
			if comparison.RetainedQueryCount != nil {
				if p == nil || rule.PolicyState != "CANDIDATE_CONFIGURED_NOT_PRODUCTION_APPROVED" || comparison.MinTransactions == nil {
					comparison.Reason = "POLICY_" + rule.PolicyState
				} else if int64(*comparison.RetainedQueryCount) >= *comparison.MinTransactions {
					comparison.State, comparison.Reason = "RETAINED_REVIEW_CANDIDATE", "EXPLICIT_CANDIDATE_THRESHOLD_MET_NOT_CONFIRMED_FRAUD"
				} else {
					comparison.State, comparison.Reason = "RETAINED_BELOW_CANDIDATE_THRESHOLD", "BELOW_CANDIDATE_THRESHOLD_NOT_NO_FRAUD"
				}
			}
			// Stable content identity includes the source key/decision/proof/token/policy, never evaluation wall time.
			identity, err := json.Marshal(struct {
				Contract, Configuration, Input, Evidence, Plan, PolicyInput, PolicyVersion, PolicyDigest string
				Decision                                                                                 time.Time
				Comparison                                                                               SenderRetainedComparison
			}{SenderRetainedReviewContract, v.Configuration, v.InputSHA256, v.EvidenceSHA256, v.PlanSHA256,
				v.PolicyInputSHA256, v.PolicyVersion, v.PolicySHA256, v.DecisionAt, comparison})
			if err != nil {
				return nil, failure("SENDER_RETAINED_REVIEW_BINDING_INVALID")
			}
			comparison.ReviewID = senderCaptureHash(identity)
			v.Comparisons = append(v.Comparisons, comparison)
		}
	}
	return v, nil
}
