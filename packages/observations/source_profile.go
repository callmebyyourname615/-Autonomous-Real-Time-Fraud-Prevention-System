package observations

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"time"
)

const SourceProfileContract = "lmps-bounded-source-profile-v1"

type SourceProfile struct {
	Contract        string             `json:"contract"`
	Basis           string             `json:"basis"`
	Records         int                `json:"records"`
	FieldPresence   map[string]int     `json:"fieldPresence"`
	Reasons         map[string]int     `json:"reasons"`
	QRQuality       map[string]int     `json:"qrQuality"`
	QRPaths         map[string]int     `json:"qrPaths"`
	Readiness       []FeatureReadiness `json:"readiness"`
	Coverage        string             `json:"coverage"`
	Score           *int               `json:"score"`
	ScoringEnabled  bool               `json:"scoringEnabled"`
	DispatchEnabled bool               `json:"dispatchEnabled"`
	ProductionReady bool               `json:"productionReady"`
}

func ProfileSourceFacts(records []SourceFacts, basis string) (SourceProfile, error) {
	p := SourceProfile{Contract: SourceProfileContract, Basis: basis, FieldPresence: map[string]int{}, Reasons: map[string]int{}, QRQuality: map[string]int{}, QRPaths: map[string]int{},
		Readiness: SourceReadiness(), Coverage: "BOUNDED_SAMPLE_NOT_HISTORY_COMPLETENESS"}
	if len(records) > 1000 || (basis != "CURRENT_PROJECTION_HINDSIGHT" && basis != "SOURCE_REVISIONS_AT_KNOWLEDGE_CUTOFF") {
		return p, failure("SOURCE_PROFILE_BOUNDS_INVALID")
	}
	for _, f := range records {
		if f.Contract != SourceFactsContract {
			return SourceProfile{}, failure("SOURCE_PROFILE_FACTS_INVALID")
		}
		p.Records++
		for _, v := range f.Available {
			p.FieldPresence[v]++
		}
		for _, v := range f.Reasons {
			p.Reasons[v]++
		}
		if q := f.QR; q != nil {
			for _, v := range []string{"STRUCTURE_" + q.Structure, "CRC_" + q.CRC, "FORMAT_" + q.Format, "SCHEME_" + q.Scheme} {
				p.QRQuality[v]++
			}
			for _, v := range q.Reasons {
				p.Reasons[v]++
			}
			for _, v := range q.TagPaths {
				p.QRPaths[v]++
			}
			for _, v := range q.Decoded.Diagnostics {
				p.QRQuality[v.Severity+"_"+v.Code+"_"+v.Path]++
			}
		}
	}
	return p, nil
}

// NDJSON header is followed by at most 1000 closed revision envelopes, not an unbounded table dump.
// All provenance/coverage fields are declarations; no approval is inferred from their existence.
type sourceHistoryHeader struct {
	SchemaVersion      string    `json:"schemaVersion"`
	Mode               string    `json:"mode"`
	View               string    `json:"view"`
	SourceSchemaSHA256 string    `json:"sourceSchemaSha256"`
	ProvenanceSHA256   string    `json:"provenanceSha256"`
	Members            []string  `json:"members"`
	Start              time.Time `json:"start"`
	TrainingEnd        time.Time `json:"trainingEnd"`
	HoldoutEnd         time.Time `json:"holdoutEnd"`
	KnowledgeCutoff    time.Time `json:"knowledgeCutoff"`
	Coverage           string    `json:"coverage"`
}

type sourceRevision struct {
	SourceID     int64           `json:"sourceId"`
	SourceTxTime time.Time       `json:"sourceTxTime"`
	ObservedAt   time.Time       `json:"observedAt"`
	Payload      json.RawMessage `json:"payload"`
}

type MoneyProposal struct {
	WindowDays              int       `json:"windowDays"`
	WindowStart             time.Time `json:"windowStart"`
	WindowEnd               time.Time `json:"windowEnd"`
	ShortDeclaredHistory    bool      `json:"shortDeclaredHistory"`
	Coverage                string    `json:"coverage"`
	Currency                string    `json:"currency"`
	TrainingRecords         int       `json:"trainingRecords"`
	HoldoutRecords          int       `json:"holdoutRecords"`
	P50Minor                *string   `json:"p50Minor"`
	P95Minor                *string   `json:"p95Minor"`
	P99Minor                *string   `json:"p99Minor"`
	HoldoutAboveTrainingP99 *int      `json:"holdoutAboveTrainingP99"`
	Status                  string    `json:"status"`
	Unit                    string    `json:"unit"`
}

type SourceHistoryReport struct {
	Contract                string          `json:"contract"`
	InputSHA256             string          `json:"inputSha256"`
	SourceSchemaSHA256      string          `json:"sourceSchemaSha256"`
	ProvenanceSHA256        string          `json:"provenanceSha256"`
	MappingSHA256           string          `json:"mappingSha256"`
	SchemeDeclarationSHA256 string          `json:"schemeDeclarationSha256"`
	Start                   time.Time       `json:"start"`
	TrainingEnd             time.Time       `json:"trainingEnd"`
	HoldoutEnd              time.Time       `json:"holdoutEnd"`
	KnowledgeCutoff         time.Time       `json:"knowledgeCutoff"`
	InputRevisions          int             `json:"inputRevisions"`
	FutureRevisionsExcluded int             `json:"futureRevisionsExcluded"`
	DuplicateRevisions      int             `json:"duplicateRevisions"`
	ConflictingSourceKeys   int             `json:"conflictingSourceKeys"`
	DistinctSourceKeys      int             `json:"distinctSourceKeys"`
	EventTimeUnavailable    int             `json:"eventTimeUnavailable"`
	EventAfterKnowledge     int             `json:"eventAfterKnowledge"`
	OutsideEventWindow      int             `json:"outsideDeclaredEventWindow"`
	Profile                 SourceProfile   `json:"profile"`
	AmountProposals         []MoneyProposal `json:"amountProposals"`
	Limitations             []string        `json:"limitations"`
}

func validWitness(s string) bool {
	h, e := hex.DecodeString(s)
	return e == nil && len(h) == 32 && strings.ToLower(s) == s && strings.Trim(s, "0") != ""
}

func sourceKey(f SourceFacts) string {
	return fmt.Sprint(f.SourceID) + "/" + f.SourceTxTime.Format("2006-01-02T15:04:05.999999999")
}

// selectRevisions is order-independent and fail-closed for ambiguous same-time conflicting content.
// A revision after the cutoff cannot replace, erase or poison a snapshot already known before it.
func selectRevisions(facts []SourceFacts, cutoff time.Time) ([]SourceFacts, int) {
	latest := map[string]SourceFacts{}
	ambiguous := map[string]bool{}
	for _, f := range facts {
		if f.KnownAt.After(cutoff) {
			continue
		}
		key := sourceKey(f)
		prev, ok := latest[key]
		if !ok || f.KnownAt.After(prev.KnownAt) {
			latest[key] = f
			ambiguous[key] = false
		} else if f.KnownAt.Equal(prev.KnownAt) && f.Digest != prev.Digest {
			ambiguous[key] = true
		}
	}
	keys := make([]string, 0, len(latest))
	for key := range latest {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	result := []SourceFacts{}
	conflicts := 0
	for _, key := range keys {
		if ambiguous[key] {
			conflicts++
		} else {
			result = append(result, latest[key])
		}
	}
	return result, conflicts
}

type sourceHistoryInput struct {
	Header                  sourceHistoryHeader
	Facts                   []SourceFacts
	InputRevisions          int
	FutureRevisionsExcluded int
	DuplicateRevisions      int
	DistinctSourceKeys      int
}

// Shared closed bounded extract validation; a header never proves coverage or live receipts.
func parseSourceHistory(data []byte, c *Configuration, mapping *SourceMapping, schemes *QRSchemes, now, cutoff time.Time) (sourceHistoryInput, error) {
	r := sourceHistoryInput{}
	bad := failure("INVALID_BOUNDED_SOURCE_HISTORY")
	if c == nil || !now.Before(c.ExpiresAt) || (c.Mode != "SYNTHETIC" && c.Mode != "OBSERVATION_SHADOW") ||
		len(c.Members) == 0 || len(c.Members) > 100 || len(data) == 0 || len(data) > 16*1024*1024 {
		return r, bad
	}
	lines := bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n"))
	if len(lines) < 1 || len(lines) > 1001 {
		return r, bad
	}
	var header sourceHistoryHeader
	if decodeClosed(lines[0], &header, true) != nil || header.SchemaVersion != "lmps-source-history-ndjson-v1" || header.Mode != c.Mode ||
		(header.View != "CURRENT_PROJECTION_HINDSIGHT" && header.View != "SOURCE_REVISIONS_AT_KNOWLEDGE_CUTOFF") ||
		!validWitness(header.SourceSchemaSHA256) || !validWitness(header.ProvenanceSHA256) || header.Coverage != "UNVERIFIED" || header.Start.IsZero() ||
		!header.Start.Before(header.TrainingEnd) || !header.TrainingEnd.Before(header.HoldoutEnd) || header.HoldoutEnd.After(header.KnowledgeCutoff) ||
		header.KnowledgeCutoff.After(now) || header.HoldoutEnd.Sub(header.Start) > 90*24*time.Hour || len(header.Members) != len(c.Members) {
		return r, bad
	}
	want, got := append([]string{}, c.Members...), append([]string{}, header.Members...)
	sort.Strings(want)
	sort.Strings(got)
	for i := range want {
		if want[i] != got[i] {
			return r, bad
		}
	}
	facts := []SourceFacts{}
	duplicate := map[string]bool{}
	keys := map[string]bool{}
	for _, line := range lines[1:] {
		var v sourceRevision
		if decodeClosed(line, &v, true) != nil || v.ObservedAt.IsZero() || v.SourceTxTime.IsZero() {
			return r, bad
		}
		r.InputRevisions++
		if v.ObservedAt.After(header.KnowledgeCutoff) || (!cutoff.IsZero() && v.ObservedAt.After(cutoff)) {
			r.FutureRevisionsExcluded++
			continue
		}
		f, err := AdaptSource(v.Payload, v.SourceID, v.SourceTxTime, v.ObservedAt, header.KnowledgeCutoff, c, mapping, schemes, now)
		if err != nil {
			return r, err
		}
		key := sourceKey(f)
		keys[key] = true
		revision := key + "/" + f.KnownAt.UTC().Format(time.RFC3339Nano) + "/" + f.Digest
		if duplicate[revision] {
			r.DuplicateRevisions++
			continue
		}
		duplicate[revision] = true
		facts = append(facts, f)
	}
	r.Header, r.Facts, r.DistinctSourceKeys = header, facts, len(keys)
	return r, nil
}

// ProfileSourceHistory only processes a pre-approved private extract; it never opens a DB connection.
func ProfileSourceHistory(data []byte, c *Configuration, mapping *SourceMapping, schemes *QRSchemes, now time.Time) (SourceHistoryReport, error) {
	r := SourceHistoryReport{Contract: SourceProfileContract, AmountProposals: []MoneyProposal{}, Limitations: []string{
		"SOURCE_RECORDS_NOT_UNIQUE_ECONOMIC_PAYMENTS", "CLOCK_CURRENCY_STATE_DECLARATIONS_NOT_APPROVAL", "COVERAGE_GAPS_COLD_START_AND_SEGMENTS_UNVERIFIED",
		"NO_ACCOUNT_PROFILE_WITHOUT_CANONICAL_IDENTITY", "NO_FRAUD_LABELS_ACCURACY_OR_RECALL", "EMPIRICAL_SOURCE_AMOUNT_BURDEN_NOT_ALERT_POLICY", "NO_SCORING_DISPATCH_OR_PRODUCTION_ACTIVATION"}}
	input, parseErr := parseSourceHistory(data, c, mapping, schemes, now, time.Time{})
	if parseErr != nil {
		return r, parseErr
	}
	header, facts := input.Header, input.Facts
	r.InputRevisions, r.FutureRevisionsExcluded, r.DuplicateRevisions = input.InputRevisions, input.FutureRevisionsExcluded, input.DuplicateRevisions
	current, conflicts := selectRevisions(facts, header.KnowledgeCutoff)
	var err error
	r.Profile, err = ProfileSourceFacts(current, header.View)
	if err != nil {
		return r, err
	}
	r.ConflictingSourceKeys = conflicts
	r.DistinctSourceKeys = input.DistinctSourceKeys
	for _, f := range current {
		if f.Preview.TxTimeUTC == nil {
			r.EventTimeUnavailable++
		} else if f.Preview.TxTimeUTC.After(f.KnownAt) {
			r.EventAfterKnowledge++
		} else if f.Preview.TxTimeUTC.Before(header.Start) || !f.Preview.TxTimeUTC.Before(header.HoldoutEnd) {
			r.OutsideEventWindow++
		}
	}
	r.Start, r.TrainingEnd, r.HoldoutEnd, r.KnowledgeCutoff = header.Start, header.TrainingEnd, header.HoldoutEnd, header.KnowledgeCutoff
	r.SourceSchemaSHA256, r.ProvenanceSHA256 = header.SourceSchemaSHA256, header.ProvenanceSHA256
	h := sha256.Sum256(data)
	r.InputSHA256 = hex.EncodeToString(h[:])
	if mapping != nil {
		r.MappingSHA256 = mapping.digest
	}
	if schemes != nil {
		r.SchemeDeclarationSHA256 = schemes.digest
	}
	if header.View == "CURRENT_PROJECTION_HINDSIGHT" {
		r.Limitations = append(r.Limitations, "CURRENT_PROJECTION_CANNOT_RECONSTRUCT_DECISION_TIME_OR_TRAIN_HOLDOUT_REPLAY")
		return r, nil
	}
	train, trainConflicts := selectRevisions(facts, header.TrainingEnd)
	holdout, holdConflicts := selectRevisions(facts, header.HoldoutEnd)
	if trainConflicts > 0 || holdConflicts > 0 {
		r.Limitations = append(r.Limitations, "AMBIGUOUS_KEYS_EXCLUDED_FROM_TEMPORAL_PROPOSALS")
	}
	collect := func(list []SourceFacts, start, end time.Time, out map[string][]*big.Int) {
		for _, f := range list {
			p := f.Preview
			if p.TxTimeUTC == nil || p.Currency == nil || p.AmountMinor == nil || p.TxTimeUTC.After(f.KnownAt) || p.TxTimeUTC.Before(start) || !p.TxTimeUTC.Before(end) {
				continue
			}
			n, ok := new(big.Int).SetString(*p.AmountMinor, 10)
			if !ok || n.Sign() < 0 {
				continue
			}
			out[*p.Currency] = append(out[*p.Currency], n)
		}
	}
	for _, days := range []int{7, 30, 90} {
		training, held := map[string][]*big.Int{}, map[string][]*big.Int{}
		requestedStart := header.TrainingEnd.Add(-time.Duration(days) * 24 * time.Hour)
		windowStart := requestedStart
		if windowStart.Before(header.Start) {
			windowStart = header.Start
		}
		collect(train, windowStart, header.TrainingEnd, training)
		collect(holdout, header.TrainingEnd, header.HoldoutEnd, held)
		currencies := map[string]bool{}
		for code := range training {
			currencies[code] = true
		}
		for code := range held {
			currencies[code] = true
		}
		codes := []string{}
		for code := range currencies {
			codes = append(codes, code)
		}
		sort.Strings(codes)
		for _, code := range codes {
			values := training[code]
			sort.Slice(values, func(i, j int) bool { return values[i].Cmp(values[j]) < 0 })
			p := MoneyProposal{Currency: code, TrainingRecords: len(values), HoldoutRecords: len(held[code]), Status: "INSUFFICIENT_SOURCE_RECORDS", Unit: "DECLARED_MINOR_UNITS_NOT_APPROVED_FINANCIAL_FLOW"}
			p.WindowDays, p.WindowStart, p.WindowEnd, p.ShortDeclaredHistory, p.Coverage = days, windowStart, header.TrainingEnd, requestedStart.Before(header.Start), "UNVERIFIED"
			if len(values) > 0 {
				quantile := func(percent int) *string { i := (len(values)*percent+99)/100 - 1; s := values[i].String(); return &s }
				p.P50Minor, p.P95Minor, p.P99Minor = quantile(50), quantile(95), quantile(99)
				if len(held[code]) > 0 {
					n := 0
					threshold, _ := new(big.Int).SetString(*p.P99Minor, 10)
					for _, v := range held[code] {
						if v.Cmp(threshold) > 0 {
							n++
						}
					}
					p.HoldoutAboveTrainingP99 = &n
					p.Status = "DESCRIPTIVE_QUANTILES_ONLY_MINIMUM_SAMPLE_AND_POLICY_UNAPPROVED"
				}
			}
			r.AmountProposals = append(r.AmountProposals, p)
		}
	}
	if len(r.AmountProposals) == 0 {
		r.Limitations = append(r.Limitations, "EXACT_AMOUNT_OR_EVENT_TIME_PREVIEW_UNAVAILABLE")
	}
	return r, nil
}
