package observations

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"regexp"
	"strings"
	"time"
)

const SourceMappingContract = "lmps-source-normalization-v1"

var currencyCodePattern = regexp.MustCompile(`^[A-Z]{3}$`)

type sourceCurrency struct {
	Code  string `json:"code"`
	Scale int    `json:"scale"`
}

func (v *sourceCurrency) UnmarshalJSON(data []byte) error {
	var p struct {
		Code  string `json:"code"`
		Scale *int   `json:"scale"`
	}
	if decodeClosed(data, &p, true) != nil || p.Scale == nil {
		return ErrPayload
	}
	v.Code, v.Scale = p.Code, *p.Scale
	return nil
}

type sourceStateRule struct {
	FromMember   string  `json:"fromMember"`
	ToMember     string  `json:"toMember"`
	Result       *string `json:"result"`
	ShouldRevert *int32  `json:"shouldrevert"`
	State        string  `json:"state"`
}

func (v *sourceStateRule) UnmarshalJSON(data []byte) error {
	type plain sourceStateRule
	return decodeClosed(data, (*plain)(v), true)
}

type sourceMappingDocument struct {
	SchemaVersion          string            `json:"schemaVersion"`
	Mode                   string            `json:"mode"`
	Version                string            `json:"version"`
	IssuedAt               time.Time         `json:"issuedAt"`
	ExpiresAt              time.Time         `json:"expiresAt"`
	Members                []string          `json:"members"`
	TxTimeUTCOffsetMinutes *int              `json:"txtimeUtcOffsetMinutes"`
	Currencies             []sourceCurrency  `json:"currencies"`
	States                 []sourceStateRule `json:"states"`
}

// SourceMapping is a private snapshot of an explicit, scoped projection document, not bank approval.
type SourceMapping struct {
	document sourceMappingDocument
	digest   string
	raw      string
}

func loadSourceMapping(path string, c *Configuration, now time.Time) (*SourceMapping, error) {
	if path == "" {
		return nil, nil
	}
	data, err := privateFile(path, 65536)
	if err != nil {
		return nil, failure("SOURCE_MAPPING_FILE_UNAVAILABLE")
	}
	m, err := ParseSourceMapping(data, c.Mode, c.Members, now)
	if err != nil {
		return nil, err
	}
	if m.document.ExpiresAt.After(c.ExpiresAt) {
		return nil, failure("SOURCE_MAPPING_EXCEEDS_OBSERVATION_SCOPE")
	}
	return m, nil
}

// ParseSourceMapping never infers a source state, currency scale or clock offset.
func ParseSourceMapping(data []byte, mode string, members []string, now time.Time) (*SourceMapping, error) {
	var d sourceMappingDocument
	invalid := failure("INVALID_SOURCE_MAPPING")
	if decodeClosed(data, &d, true) != nil || d.SchemaVersion != SourceMappingContract || d.Mode != mode ||
		(mode != "SYNTHETIC" && mode != "OBSERVATION_SHADOW") || !namePattern.MatchString(d.Version) ||
		d.IssuedAt.IsZero() || now.Before(d.IssuedAt) || !now.Before(d.ExpiresAt) ||
		d.ExpiresAt.Sub(d.IssuedAt) > 24*time.Hour || len(d.Members) == 0 || len(d.Members) > 100 ||
		len(d.Currencies) > 32 || len(d.States) > 256 {
		return nil, invalid
	}
	if mode == "SYNTHETIC" && !strings.HasPrefix(d.Version, "SIM-") {
		return nil, invalid
	}
	if d.TxTimeUTCOffsetMinutes != nil && (*d.TxTimeUTCOffsetMinutes < -840 || *d.TxTimeUTCOffsetMinutes > 840) {
		return nil, invalid
	}
	scope := map[string]bool{}
	for _, m := range d.Members {
		if scope[m] || !validText(m, 1024) || (mode == "SYNTHETIC" && !strings.HasPrefix(m, "SIM-")) {
			return nil, invalid
		}
		found := false
		for _, allowed := range members {
			found = found || m == allowed
		}
		if !found {
			return nil, invalid
		}
		scope[m] = true
	}
	seen := map[string]bool{}
	for _, c := range d.Currencies {
		if !currencyCodePattern.MatchString(c.Code) || c.Scale < 0 || c.Scale > 18 || seen[c.Code] {
			return nil, invalid
		}
		seen[c.Code] = true
	}
	seen = map[string]bool{}
	for _, r := range d.States {
		if !scope[r.FromMember] || !scope[r.ToMember] ||
			(r.Result != nil && *r.Result != "" && !validText(*r.Result, 1024)) ||
			(r.State != "UNKNOWN" && r.State != "SUCCESS" && r.State != "FAILED" && r.State != "PENDING") ||
			(r.State != "UNKNOWN" && (r.Result == nil || *r.Result == "")) {
			return nil, invalid
		}
		key, _ := json.Marshal([]any{r.FromMember, r.ToMember, r.Result, r.ShouldRevert})
		if seen[string(key)] {
			return nil, invalid
		}
		seen[string(key)] = true
	}
	h := sha256.Sum256(data)
	return &SourceMapping{document: d, digest: hex.EncodeToString(h[:]), raw: string(data)}, nil
}

type SourceProjection struct {
	SchemaVersion  string     `json:"schemaVersion"`
	MappingVersion string     `json:"mappingVersion"`
	MappingDigest  string     `json:"mappingSha256"`
	ProposedState  string     `json:"proposedState"`
	TxTimeUTC      *time.Time `json:"txtimeUtc"`
	Currency       *string    `json:"currency"`
	AmountMinor    *string    `json:"amountMinor"`
	CoreStatus     string     `json:"coreStatus"`
	Score          *int       `json:"score"`
	Blockers       []string   `json:"blockers"`
}

// ProjectSource accepts an already DecodeTyped-validated payload. It is a preview, not a financial verdict.
func ProjectSource(p Payload, m *SourceMapping, now time.Time) (SourceProjection, error) {
	r := SourceProjection{SchemaVersion: SourceMappingContract, MappingVersion: "UNMAPPED", ProposedState: "UNKNOWN",
		CoreStatus: "BLOCKED", Blockers: []string{"ACCOUNT_IDENTITY_UNVERIFIED", "REAL_RULESET_NOT_CONFIGURED"}}
	if p.FromMember == nil || p.ToMember == nil || !validDecimal(p.Amount) {
		return r, ErrPayload
	}
	wall, err := parseWall(p.TxTime)
	if err != nil {
		return r, ErrPayload
	}
	if m != nil {
		if now.Before(m.document.IssuedAt) || !now.Before(m.document.ExpiresAt) {
			return r, failure("SOURCE_MAPPING_EXPIRED_OR_NOT_YET_VALID")
		}
		from, to := false, false
		for _, v := range m.document.Members {
			from, to = from || v == *p.FromMember, to || v == *p.ToMember
		}
		if !from || !to {
			r.Blockers = append(r.Blockers, "SOURCE_MAPPING_SCOPE_UNCOVERED")
			m = nil
		}
	}
	if m == nil {
		r.Blockers = append(r.Blockers, "SOURCE_MAPPING_UNAVAILABLE")
		return r, nil
	}
	r.MappingVersion, r.MappingDigest = m.document.Version, m.digest
	for _, rule := range m.document.States {
		if rule.FromMember == *p.FromMember && rule.ToMember == *p.ToMember &&
			equalString(rule.Result, p.Result) && equalInt32(rule.ShouldRevert, p.ReversalCode) {
			r.ProposedState = rule.State
			break
		}
	}
	if r.ProposedState == "UNKNOWN" {
		r.Blockers = append(r.Blockers, "SOURCE_STATE_UNMAPPED")
	}
	if m.document.TxTimeUTCOffsetMinutes == nil {
		r.Blockers = append(r.Blockers, "SOURCE_CLOCK_UNMAPPED")
	} else {
		u := wall.Add(-time.Duration(*m.document.TxTimeUTCOffsetMinutes) * time.Minute)
		if u.Year() < 1 || u.Year() > 9999 {
			return r, failure("SOURCE_CLOCK_OUT_OF_RANGE")
		}
		r.TxTimeUTC = &u
	}
	for _, c := range m.document.Currencies {
		if p.Currency != nil && c.Code == *p.Currency {
			code := c.Code
			r.Currency = &code
			if p.Amount != nil {
				r.AmountMinor = exactMinor(*p.Amount, c.Scale)
			}
			break
		}
	}
	if r.Currency == nil {
		r.Blockers = append(r.Blockers, "SOURCE_CURRENCY_UNMAPPED")
	} else if r.AmountMinor == nil {
		r.Blockers = append(r.Blockers, "SOURCE_AMOUNT_MISSING_OR_NOT_EXACT")
	}
	return r, nil
}

func equalString(a, b *string) bool { return a == nil && b == nil || a != nil && b != nil && *a == *b }
func equalInt32(a, b *int32) bool   { return a == nil && b == nil || a != nil && b != nil && *a == *b }

// Never round/truncate fractional units or use floating point for money.
func exactMinor(value string, scale int) *string {
	parts := strings.SplitN(strings.TrimPrefix(value, "-"), ".", 2)
	fraction := ""
	if len(parts) == 2 {
		fraction = parts[1]
	}
	if len(fraction) > scale {
		if strings.Trim(fraction[scale:], "0") != "" {
			return nil
		}
		fraction = fraction[:scale]
	}
	digits := parts[0] + fraction + strings.Repeat("0", scale-len(fraction))
	n, ok := new(big.Int).SetString(digits, 10)
	if !ok {
		return nil
	}
	if strings.HasPrefix(value, "-") {
		n.Neg(n)
	}
	s := n.String()
	return &s
}
