package observations

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"
)

const SenderFrequencyContract = "lmps-r002-r014-sender-frequency-v1"
const SenderFrequencyPolicyContract = "lmps-r002-r014-candidate-policy-v1"
const SenderFrequencyQueryContract = "lmps-r002-r014-query-v1"
const senderEventClock = "TXTIME_LAOS_UTC_PLUS_07"
const senderCountBasis = "DISTINCT_SOURCE_KEY_HISTORY_PLUS_CURRENT_ONCE"

var senderWindows = []struct {
	ID      string
	Seconds int
}{{"R002", 60}, {"R014", 300}}

type senderThreshold struct {
	ID              string `json:"id"`
	WindowSeconds   int    `json:"windowSeconds"`
	MinTransactions int64  `json:"minTransactions"`
}

func (v *senderThreshold) UnmarshalJSON(data []byte) error {
	type plain senderThreshold
	return decodeClosed(data, (*plain)(v), true)
}

type senderPolicyDocument struct {
	SchemaVersion string            `json:"schemaVersion"`
	Mode          string            `json:"mode"`
	Configuration string            `json:"configuration"`
	Version       string            `json:"version"`
	EvidenceRef   string            `json:"evidenceRef"`
	IssuedAt      time.Time         `json:"issuedAt"`
	ExpiresAt     time.Time         `json:"expiresAt"`
	Members       []string          `json:"members"`
	EventClock    string            `json:"eventClock"`
	Identity      string            `json:"identity"`
	CountBasis    string            `json:"countBasis"`
	Purpose       string            `json:"purpose"`
	Rules         []senderThreshold `json:"rules"`
}

// No built-in threshold or production approval: these are explicitly selected review candidates.
func parseSenderPolicy(data []byte, c *Configuration, now time.Time) (*senderPolicyDocument, string, string) {
	if len(data) == 0 {
		return nil, "UNAVAILABLE", ""
	}
	var p senderPolicyDocument
	invalid := "INVALID"
	if decodeClosed(data, &p, true) != nil || p.SchemaVersion != SenderFrequencyPolicyContract || p.Mode != c.Mode ||
		p.Configuration != c.id || !namePattern.MatchString(p.Version) || !validText(p.EvidenceRef, 256) ||
		strings.TrimSpace(p.EvidenceRef) == "" || p.IssuedAt.IsZero() || !p.IssuedAt.Before(p.ExpiresAt) ||
		p.ExpiresAt.Sub(p.IssuedAt) > 24*time.Hour || p.ExpiresAt.After(c.ExpiresAt) ||
		p.EventClock != senderEventClock || p.Identity != TokenContract || p.CountBasis != senderCountBasis ||
		p.Purpose != "CANDIDATE_REVIEW_ONLY" || len(p.Members) < 1 || len(p.Members) > 100 || len(p.Rules) != 2 ||
		(c.Mode == "SYNTHETIC" && (!strings.HasPrefix(p.Version, "SIM-") || !strings.HasPrefix(p.EvidenceRef, "SIM-"))) {
		return nil, invalid, ""
	}
	seen := map[string]bool{}
	for _, member := range p.Members {
		allowed := false
		for _, m := range c.Members {
			allowed = allowed || member == m
		}
		if seen[member] || !allowed {
			return nil, invalid, ""
		}
		seen[member] = true
	}
	seen = map[string]bool{}
	for _, rule := range p.Rules {
		if seen[rule.ID] || rule.MinTransactions < 1 ||
			(rule.ID != "R002" || rule.WindowSeconds != 60) && (rule.ID != "R014" || rule.WindowSeconds != 300) {
			return nil, invalid, ""
		}
		seen[rule.ID] = true
	}
	if now.Before(p.IssuedAt) {
		return nil, "NOT_YET_VALID", ""
	}
	if !now.Before(p.ExpiresAt) {
		return nil, "EXPIRED", ""
	}
	h := sha256.Sum256(data)
	return &p, "CANDIDATE_CONFIGURED_NOT_PRODUCTION_APPROVED", hex.EncodeToString(h[:])
}
