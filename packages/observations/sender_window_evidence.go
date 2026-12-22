package observations

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

const SenderWindowContract = "lmps-single-sender-window-v1"
const SenderWindowRequestContract = "lmps-single-sender-window-request-v1"

type SenderWindowIndex struct {
	Name       string `json:"name"`
	Definition string `json:"definition"`
	Usable     bool   `json:"usable"`
}

type SenderWindowBody struct {
	Contract              string              `json:"contract"`
	Configuration         string              `json:"configuration"`
	Mode                  string              `json:"mode"`
	SnapshotAt            time.Time           `json:"snapshotAt"`
	DatabaseInstance      time.Time           `json:"databaseInstance"`
	DatabaseSnapshot      string              `json:"databaseSnapshot"`
	SenderMember          string              `json:"senderMember"`
	Sender                Token               `json:"sender"`
	Current               senderTarget        `json:"current"`
	EventFrom             time.Time           `json:"eventFrom"`
	EventTo               time.Time           `json:"eventTo"`
	ProducerSHA256        string              `json:"producerSha256"`
	IntakeSHA256          string              `json:"intakeSha256"`
	TypedSHA256           string              `json:"typedSha256"`
	ScopeIndexSHA256      string              `json:"scopeIndexSha256"`
	SourceKeyIndexSHA256  string              `json:"sourceKeyIndexSha256"`
	Indexes               []SenderWindowIndex `json:"indexes"`
	SelectedIndex         string              `json:"selectedIndex"`
	Plan                  json.RawMessage     `json:"plan"`
	PlanSHA256            string              `json:"planSha256"`
	PlanUsesIndex         bool                `json:"planUsesIndex"`
	CandidateRows         int                 `json:"candidateRows"`
	CandidateKeys         int                 `json:"candidateKeys"`
	CandidateOverflow     bool                `json:"candidateOverflow"`
	CandidateCurrentSeen  bool                `json:"candidateCurrentSeen"`
	RevisionRows          int                 `json:"revisionRows"`
	ExaminedKeys          int                 `json:"examinedKeys"`
	RevisionOverflow      bool                `json:"revisionOverflow"`
	ConflictingKeys       int                 `json:"conflictingKeys"`
	ExcludedSenderKeys    int                 `json:"excludedSenderKeys"`
	ExcludedScopeKeys     int                 `json:"excludedScopeKeys"`
	FutureRows            int                 `json:"futureRows"`
	CapturedRevisions     int                 `json:"capturedRevisions"`
	RecordsSHA256         string              `json:"recordsSha256"`
	VerifiedReceiptAndACK int                 `json:"verifiedReceiptAndAckAtCapture"`
	MissingCurrentReceipt int                 `json:"missingCurrentReceipt"`
	ReceiptAfterCutoff    int                 `json:"receiptAcceptedAfterCutoff"`
	Gate                  string              `json:"gate"`
}

type signedSenderWindow struct {
	Body       string `json:"body"`
	KeyVersion string `json:"keyVersion"`
	MAC        string `json:"mac"`
}

func senderWindowMAC(secret, data []byte) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(SenderWindowContract + "\x00collector-evidence\x00"))
	m.Write(data)
	return m.Sum(nil)
}

func signSenderWindow(c *Configuration, body SenderWindowBody) ([]byte, error) {
	b, err := json.Marshal(body)
	if err != nil || len(b) > 28000 || len(c.Keys) == 0 || len(c.Keys[0].secret) != 32 {
		return nil, failure("SENDER_WINDOW_EVIDENCE_SIZE_OR_KEY_INVALID")
	}
	return json.Marshal(signedSenderWindow{Body: string(b), KeyVersion: c.Keys[0].Version, MAC: hex.EncodeToString(senderWindowMAC(c.Keys[0].secret, b))})
}

type SenderWindowRuleEvidence struct {
	ID                 string `json:"id"`
	RetainedQueryCount *int   `json:"retainedQueryCount"`
	FullSourceCount    *int   `json:"fullSourceCount"`
}

type SenderWindowVerification struct {
	Contract               string                     `json:"contract"`
	CollectorAuthenticated bool                       `json:"collectorAuthenticated"`
	State                  string                     `json:"state"`
	RetainedQueryComplete  bool                       `json:"retainedQueryComplete"`
	Scope                  string                     `json:"scope"`
	SnapshotAt             time.Time                  `json:"snapshotAt"`
	EvidenceSHA256         string                     `json:"evidenceSha256"`
	PlanSHA256             string                     `json:"planSha256"`
	AccessGate             string                     `json:"accessGate"`
	CandidateOverflow      bool                       `json:"candidateOverflow"`
	RevisionOverflow       bool                       `json:"revisionOverflow"`
	ConflictingKeys        int                        `json:"conflictingKeys"`
	ExcludedSenderKeys     int                        `json:"excludedSenderKeys"`
	ExcludedScopeKeys      int                        `json:"excludedScopeKeys"`
	CandidateRows          int                        `json:"candidateRows"`
	RevisionRows           int                        `json:"revisionRows"`
	MissingCurrentReceipt  int                        `json:"missingCurrentReceipt"`
	Rules                  []SenderWindowRuleEvidence `json:"rules"`
	MissingWitnesses       []string                   `json:"missingWitnesses"`
}

// Authenticates collector facts with the existing loaded scope key and a separate standard HMAC domain.
// This verifies the retained snapshot query, never an operator declaration of complete real event history.
func verifySenderWindow(data []byte, c *Configuration, request, evidence []byte, r SenderFrequencyReport, now time.Time) (*SenderWindowVerification, error) {
	bad := failure("SENDER_WINDOW_EVIDENCE_INVALID")
	var signed signedSenderWindow
	var body SenderWindowBody
	var q senderQuery
	if c == nil || decodeClosed(evidence, &signed, true) != nil || decodeClosed([]byte(signed.Body), &body, true) != nil || decodeClosed(request, &q, true) != nil {
		return nil, bad
	}
	tag, err := hex.DecodeString(signed.MAC)
	if err != nil || len(tag) != 32 {
		return nil, bad
	}
	verified := false
	for _, key := range c.Keys {
		if key.Version == signed.KeyVersion && len(key.secret) == 32 {
			verified = hmac.Equal(tag, senderWindowMAC(key.secret, []byte(signed.Body)))
		}
	}
	if !verified || body.Contract != SenderWindowContract || body.Configuration != c.id || body.Mode != c.Mode || body.SnapshotAt.After(now) ||
		!now.Before(c.ExpiresAt) || body.ProducerSHA256 != producerDigest || body.IntakeSHA256 != schemaDigest() || body.TypedSHA256 != typedSchemaDigest() ||
		len(q.Targets) != 1 || q.Targets[0].SourceID != body.Current.SourceID || !q.Targets[0].SourceTxTime.Equal(body.Current.SourceTxTime) || q.Configuration != c.id || q.Coverage != "UNVERIFIED" || !q.DecisionAt.Equal(body.SnapshotAt) ||
		body.CandidateRows < 0 || body.CandidateRows > 1001 || body.RevisionRows < 0 || body.RevisionRows > 1001 || body.CapturedRevisions < 1 || body.CapturedRevisions > 1000 ||
		body.PlanSHA256 != senderCaptureHash(body.Plan) || !validWitness(body.ScopeIndexSHA256) || !validWitness(body.SourceKeyIndexSHA256) {
		return nil, bad
	}
	input, err := parseSourceHistory(data, c, nil, nil, now, q.DecisionAt)
	if err != nil {
		return nil, err
	}
	if input.Header.ProvenanceSHA256 != senderCaptureHash(evidence) || !input.Header.Start.Equal(body.EventFrom) || !input.Header.HoldoutEnd.Equal(body.EventTo) ||
		input.DuplicateRevisions != 0 || input.FutureRevisionsExcluded != 0 || len(input.Facts) != body.CapturedRevisions {
		return nil, bad
	}
	var records []byte
	lines := bytesAfterHeader(data)
	records = lines
	if senderCaptureHash(records) != body.RecordsSHA256 {
		return nil, bad
	}
	keys := map[string]bool{}
	currentFound := false
	for _, f := range input.Facts {
		if f.Payload.FromAccount == nil || f.Payload.FromMember == nil {
			return nil, bad
		}
		tokens, err := c.tokens(*f.Payload.FromMember, *f.Payload.FromAccount)
		if err != nil {
			return nil, bad
		}
		matched := false
		for _, token := range tokens {
			matched = matched || token == body.Sender
		}
		event, valid := senderEventTime(f)
		key := sourceKey(f)
		if !matched || *f.Payload.FromMember != body.SenderMember || !valid || event.Before(body.EventFrom) || !event.Before(body.EventTo) || keys[key] {
			return nil, bad
		}
		keys[key] = true
		currentFound = currentFound || (f.SourceID == body.Current.SourceID && f.SourceTxTime.Equal(body.Current.SourceTxTime))
	}
	if !currentFound || len(r.Results) != 1 {
		return nil, bad
	}
	complete := body.Gate == "" && body.PlanUsesIndex && body.SelectedIndex != "" && body.CandidateCurrentSeen && !body.CandidateOverflow && !body.RevisionOverflow &&
		body.CandidateRows <= 1000 && body.RevisionRows <= 1000 && body.ConflictingKeys == 0 && body.ExaminedKeys == body.CandidateKeys
	v := &SenderWindowVerification{Contract: SenderWindowContract, CollectorAuthenticated: true, State: "RETAINED_QUERY_INCOMPLETE", RetainedQueryComplete: complete,
		Scope: "SNAPSHOT_VISIBLE_RETAINED_OUTBOX;EXACT_SENDER;CURRENT_APPROVED_MEMBER_PAIRS;NOT_ALL_REAL_TRANSACTIONS", SnapshotAt: body.SnapshotAt,
		EvidenceSHA256: senderCaptureHash(evidence), PlanSHA256: body.PlanSHA256, AccessGate: body.Gate, CandidateOverflow: body.CandidateOverflow, RevisionOverflow: body.RevisionOverflow, ConflictingKeys: body.ConflictingKeys, ExcludedSenderKeys: body.ExcludedSenderKeys, ExcludedScopeKeys: body.ExcludedScopeKeys, CandidateRows: body.CandidateRows, RevisionRows: body.RevisionRows, MissingCurrentReceipt: body.MissingCurrentReceipt,
		Rules: []SenderWindowRuleEvidence{}, MissingWitnesses: []string{"RETENTION_AND_PURGE_CONTINUITY_UNVERIFIED", "SOURCE_CAPTURE_AND_RECONCILIATION_CLOSURE_UNVERIFIED",
			"LATE_ARRIVAL_AND_CORRECTION_CLOSURE_UNVERIFIED", "OBSERVED_AT_NOT_COMMIT_OR_EXTERNAL_KNOWLEDGE_PROOF", "CURRENT_RECEIPT_ACK_NOT_HISTORICAL_KNOWLEDGE_PROOF", "OUTSIDE_APPROVED_MEMBER_PAIRS_UNAVAILABLE"}}
	if complete {
		v.State = "AUTHENTICATED_RETAINED_SNAPSHOT_QUERY_COMPLETE_REAL_COVERAGE_UNVERIFIED"
	} else {
		v.MissingWitnesses = append(v.MissingWitnesses, "BOUNDED_SENDER_QUERY_OR_REVISION_ENUMERATION_INCOMPLETE")
	}
	for _, rule := range r.Results[0].Rules {
		value := SenderWindowRuleEvidence{ID: rule.ID}
		if complete && rule.InputState == "AVAILABLE" {
			value.RetainedQueryCount = rule.SampleCount
		}
		v.Rules = append(v.Rules, value)
	}
	return v, nil
}

func bytesAfterHeader(data []byte) []byte {
	for i, b := range data {
		if b == '\n' {
			return data[i+1:]
		}
	}
	return nil
}

func EvaluateSenderFrequencyWithWindowEvidence(data []byte, c *Configuration, request, policy, evidence []byte, now time.Time) (SenderFrequencyReport, error) {
	r, err := EvaluateSenderFrequency(data, c, request, policy, now)
	if err != nil {
		return r, err
	}
	if len(evidence) > 0 {
		v, err := verifySenderWindow(data, c, request, evidence, r, now)
		if err != nil {
			return SenderFrequencyReport{}, err
		}
		r.WindowEvidence = v
	}
	r.RetainedReview, err = senderRetainedReview(c, request, policy, r, now)
	if err != nil {
		return SenderFrequencyReport{}, err
	}
	return r, nil
}
