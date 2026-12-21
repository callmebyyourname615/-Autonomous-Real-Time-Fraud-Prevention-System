package observations

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"time"
)

const SourceFactsContract = "lmps-transfer-private-facts-v1"

// SourceFacts describes a source record revision, never a unique economic payment.
// Source key, member/account aliases, timestamps, amounts and QR values are private.
type SourceFacts struct {
	Contract        string           `json:"contract"`
	Available       []string         `json:"available"`
	Reasons         []string         `json:"reasons"`
	FinancialState  string           `json:"financialState"`
	AccountVerified bool             `json:"accountVerified"`
	Score           *int             `json:"score"`
	QR              *QRFacts         `json:"qr,omitempty"`
	SourceID        int64            `json:"-"`
	SourceTxTime    time.Time        `json:"-"`
	KnownAt         time.Time        `json:"-"`
	Digest          string           `json:"-"`
	Payload         Payload          `json:"-"`
	Preview         SourceProjection `json:"-"`
}

// AdaptSource validates the real producer envelope and the composite source key before adaptation.
// Declared clocks/currency scales remain previews; result=OK/revert=0 never establishes success.
func AdaptSource(data []byte, id int64, sourceTime, knownAt, cutoff time.Time, c *Configuration, mapping *SourceMapping, schemes *QRSchemes, now time.Time) (SourceFacts, error) {
	f := SourceFacts{Contract: SourceFactsContract, Available: []string{}, Reasons: []string{}, FinancialState: "UNKNOWN"}
	if c == nil || !now.Before(c.ExpiresAt) || (c.Mode != "SYNTHETIC" && c.Mode != "OBSERVATION_SHADOW") || now.Before(cutoff) || knownAt.IsZero() || cutoff.IsZero() || knownAt.After(cutoff) {
		return f, failure("SOURCE_FACTS_KNOWLEDGE_OR_SCOPE_INVALID")
	}
	p, err := DecodeTyped(data, id, sourceTime, c.Mode == "SYNTHETIC")
	if err != nil {
		return f, err
	}
	from, to := false, false
	for _, m := range c.Members {
		from = from || m == *p.FromMember
		to = to || m == *p.ToMember
	}
	if !from || !to {
		return f, failure("SOURCE_FACTS_MEMBER_SCOPE_INVALID")
	}
	f.SourceID, f.SourceTxTime, f.KnownAt, f.Payload = id, sourceTime, knownAt, p
	// Canonical typed content removes JSON spacing/order differences, never source value differences.
	content := p
	content.Operation = ""
	canonical, err := json.Marshal(content)
	if err != nil {
		return f, ErrPayload
	}
	h := sha256.Sum256(canonical)
	f.Digest = hex.EncodeToString(h[:])
	f.Available = append(f.Available, "SOURCE_COMPOSITE_KEY", "SOURCE_MEMBER_PAIR", "SOURCE_WALL_TIME", "REVISION_KNOWLEDGE_TIME")
	for name, value := range map[string]*string{"SOURCE_SENDER_REPRESENTATION": p.FromAccount, "SOURCE_RECEIVER_REPRESENTATION": p.ToAccount, "SOURCE_REFERENCE_NONUNIQUE": p.Reference,
		"SOURCE_CHANNEL_LITERAL": p.FromChannel, "SOURCE_AMOUNT_DECIMAL": p.Amount, "SOURCE_CURRENCY_LITERAL": p.Currency, "SOURCE_RESULT_LITERAL": p.Result, "SOURCE_ORIGINAL_REFERENCE_NONUNIQUE": p.OriginalReference} {
		if value != nil && *value != "" {
			f.Available = append(f.Available, name)
		}
	}
	if p.ReversalCode != nil {
		f.Available = append(f.Available, "SOURCE_REVERSAL_FLAG_LITERAL")
	}
	f.Preview, err = ProjectSource(p, mapping, now)
	if err != nil {
		return f, err
	}
	if f.Preview.TxTimeUTC != nil {
		f.Available = append(f.Available, "DECLARED_EVENT_TIME_PREVIEW")
		if f.Preview.TxTimeUTC.After(knownAt) {
			f.Reasons = append(f.Reasons, "DECLARED_EVENT_TIME_AFTER_REVISION_KNOWLEDGE")
		}
	}
	if f.Preview.Currency != nil && f.Preview.AmountMinor != nil {
		f.Available = append(f.Available, "DECLARED_EXACT_MONEY_PREVIEW")
	}
	f.Reasons = append(f.Reasons, f.Preview.Blockers...)
	f.Reasons = append(f.Reasons, "ECONOMIC_ATTEMPT_IDENTITY_UNAVAILABLE", "FINANCIAL_FINALITY_UNVERIFIED", "HISTORICAL_COVERAGE_UNVERIFIED", "SOURCE_CLOCK_AND_CURRENCY_DECLARATION_NOT_APPROVAL")
	if p.ToType != nil && *p.ToType == "QR" {
		raw := ""
		if p.ToAccount != nil {
			raw = *p.ToAccount
		}
		q := DecodeSourceQR(raw, schemes, *p.FromMember, *p.ToMember, now)
		f.QR = &q
		for _, name := range q.Available {
			f.Available = append(f.Available, "QR_"+name)
		}
	}
	sort.Strings(f.Available)
	sort.Strings(f.Reasons)
	return f, nil
}
