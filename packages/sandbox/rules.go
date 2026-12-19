package sandbox

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"lmps-secure/packages/contracts"
	"math/big"
	"time"
)

const RuleVersion = "synthetic-candidate-rules-v1"

type CandidateRule struct {
	ID        string `json:"id"`
	Feature   string `json:"feature"`
	Threshold int64  `json:"threshold"`
	Points    int    `json:"points"`
}

type ruleDocument struct {
	SchemaVersion string            `json:"schemaVersion"`
	Mode          string            `json:"mode"`
	Version       string            `json:"version"`
	IssuedAt      time.Time         `json:"issuedAt"`
	ExpiresAt     time.Time         `json:"expiresAt"`
	Members       map[string]string `json:"members"`
	Monitor       int               `json:"monitorThreshold"`
	Block         int               `json:"blockThreshold"`
	Rules         []CandidateRule   `json:"rules"`
}

// RuleCatalog holds a verified private copy; candidate results never authorize dispatch.
type RuleCatalog struct {
	document ruleDocument
	digest   string
}

func ruleGroup(feature string) string {
	switch feature {
	case "AMOUNT_MEDIAN_BPS", "AMOUNT_PROFILE_30_BPS", "AMOUNT_PROFILE_90_BPS", "AMOUNT_BEHAVIOR_P90_30_BPS":
		return "AMOUNT"
	case "ATTEMPTS_1M", "ATTEMPTS_5M", "ATTEMPTS_10M", "ATTEMPTS_1H", "ATTEMPTS_24H", "DISTINCT_RECIPIENTS_5M", "FLOW_INCOMING_5M_LAK", "FLOW_PROJECTED_TURNOVER_5M_BPS":
		return "VELOCITY"
	case "RECIPIENT_UNSEEN_24H", "GRAPH_FAN_IN_24H", "GRAPH_FAN_OUT_24H", "GRAPH_CYCLES_3_24H":
		return "RECIPIENT"
	case "READY_COUNT", "SENDING_COUNT", "UNKNOWN_COUNT":
		return "UNRESOLVED"
	}
	return ""
}

func VerifyRules(body, signature []byte, key ed25519.PublicKey, now time.Time) (*RuleCatalog, error) {
	invalid := errors.New("invalid or expired signed synthetic candidate rules")
	if len(body) > 65536 || len(signature) > 1024 || len(key) != ed25519.PublicKeySize {
		return nil, invalid
	}
	sig, err := base64.StdEncoding.DecodeString(string(signature))
	var d ruleDocument
	if err != nil || !ed25519.Verify(key, body, sig) || decodeControl(body, &d) != nil ||
		d.SchemaVersion != RuleVersion || d.Mode != "SYNTHETIC" || !syntheticID.MatchString(d.Version) ||
		d.IssuedAt.IsZero() || d.ExpiresAt.IsZero() || now.Before(d.IssuedAt) || !now.Before(d.ExpiresAt) ||
		d.ExpiresAt.Sub(d.IssuedAt) > 7*24*time.Hour || len(d.Members) < 1 || len(d.Members) > 100 ||
		d.Monitor < 1 || d.Block <= d.Monitor || d.Block > 100 || len(d.Rules) < 1 || len(d.Rules) > 64 {
		return nil, invalid
	}
	for member, service := range d.Members {
		if !syntheticID.MatchString(member) || service != "SIM-TRANSFER" {
			return nil, invalid
		}
	}
	seen := map[string]bool{}
	for _, rule := range d.Rules {
		if !syntheticID.MatchString(rule.ID) || seen[rule.ID] || ruleGroup(rule.Feature) == "" || rule.Threshold < 1 || rule.Points < 1 || rule.Points > 100 || (rule.Feature == "RECIPIENT_UNSEEN_24H" && rule.Threshold != 1) {
			return nil, invalid
		}
		seen[rule.ID] = true
	}
	digest := sha256.Sum256(body)
	return &RuleCatalog{d, hex.EncodeToString(digest[:])}, nil
}

func (c *RuleCatalog) Scope(member, service string, now time.Time) error {
	if c == nil || c.digest == "" || service != "SIM-TRANSFER" || c.document.Members[member] != service || now.Before(c.document.IssuedAt) || !now.Before(c.document.ExpiresAt) {
		return errors.New("synthetic candidate rules unavailable for this scope")
	}
	return nil
}

type RuleInput struct {
	FlowIncoming5mLak      *string                    `json:"flowIncoming5mLak"`
	FlowTurnover5mBps      *string                    `json:"flowTurnover5mBps"`
	Behavior30P90          *int64                     `json:"behavior30P90Lak"`
	GraphFanIn             *int                       `json:"graphFanIn"`
	GraphFanOut            *int                       `json:"graphFanOut"`
	GraphCycles            *int                       `json:"graphCyclesDepth3"`
	Member                 string                     `json:"member"`
	Service                string                     `json:"service"`
	Currency               string                     `json:"currency"`
	AsOf                   time.Time                  `json:"asOf"`
	Amount                 int64                      `json:"amountLak"`
	Median                 int64                      `json:"medianLak"`
	Attempts               int                        `json:"attempts5m"`
	Signals                *contracts.VelocitySignals `json:"signals"`
	Profile30Median        *int64                     `json:"profile30MedianLak"`
	Profile90Median        *int64                     `json:"profile90MedianLak"`
	RecipientPriorAttempts *int                       `json:"recipientPriorAttempts"`
	Ready                  *int                       `json:"ready"`
	Sending                *int                       `json:"sending"`
	Unknown                *int                       `json:"unknown"`
}

func CandidateInput(p Payment, asOf time.Time, attempts int, evidence *DecisionEvidence) RuleInput {
	i := RuleInput{Member: p.Member, Service: p.Service, Currency: p.Currency, AsOf: asOf,
		Amount: evidence.Amount, Median: evidence.Median, Attempts: attempts, Signals: evidence.Signals}
	if evidence.Profile != nil {
		for _, w := range evidence.Profile.Windows {
			if w.Status == "AVAILABLE" && w.Days == 30 {
				i.Profile30Median = w.Median
			}
			if w.Status == "AVAILABLE" && w.Days == 90 {
				i.Profile90Median = w.Median
			}
		}
	}
	if evidence.RiskContext != nil {
		i.RecipientPriorAttempts = &evidence.RiskContext.Recipient.PriorAttempts
		i.Ready, i.Sending, i.Unknown = evidence.RiskContext.Unresolved.Ready, evidence.RiskContext.Unresolved.Sending, evidence.RiskContext.Unresolved.Unknown
	}
	if b := evidence.Behavior; b != nil {
		if b.Flows.Status == "AVAILABLE" && len(b.Flows.Windows) == 3 {
			i.FlowIncoming5mLak = &b.Flows.Windows[0].IncomingLak
			i.FlowTurnover5mBps = b.Flows.Windows[0].ProjectedTurnoverBps
		}
		if b.AnalysisStatus == "AVAILABLE" && b.Snapshot != nil {
			for _, p := range b.Snapshot.Profiles {
				if p.Days == 30 && p.Status == "AVAILABLE" {
					i.Behavior30P90 = p.P90
				}
			}
			if g := b.Snapshot.Graph; g.Status == "AVAILABLE" {
				i.GraphFanIn, i.GraphFanOut, i.GraphCycles = g.FanIn, g.FanOut, g.CyclesDepth3
			}
		}
	}
	return i
}

func (i RuleInput) valid(now time.Time) bool {
	s := i.Signals
	if !syntheticID.MatchString(i.Member) || i.Service != "SIM-TRANSFER" || i.Currency != "LAK" || i.AsOf.IsZero() || i.AsOf.After(now) || i.Amount <= 0 || i.Median <= 0 ||
		s == nil || s.Version != "synthetic-velocity-v1" || s.Attempts1m < 1 || s.Attempts1m > i.Attempts || i.Attempts > s.Attempts10m || s.Attempts10m > s.Attempts1h || s.Attempts1h > s.Attempts24h || s.Attempts24h > contracts.MaxActivityCount ||
		s.DistinctRecipients5m < 1 || s.DistinctRecipients5m > i.Attempts || len(s.AttemptAmount5m) > 40 {
		return false
	}
	total, ok := new(big.Int).SetString(s.AttemptAmount5m, 10)
	if !ok || total.Sign() <= 0 || total.Cmp(big.NewInt(i.Amount)) < 0 {
		return false
	}
	for _, digit := range s.AttemptAmount5m {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	for _, median := range []*int64{i.Profile30Median, i.Profile90Median, i.Behavior30P90} {
		if median != nil && *median <= 0 {
			return false
		}
	}
	for _, text := range []*string{i.FlowIncoming5mLak, i.FlowTurnover5mBps} {
		if text != nil {
			value, ok := new(big.Int).SetString(*text, 10)
			if !ok || len(*text) > 50 || value.Sign() < 0 || value.String() != *text {
				return false
			}
		}
	}
	for _, count := range []*int{i.GraphFanIn, i.GraphFanOut, i.GraphCycles} {
		if count != nil && (*count < 0 || *count > 5000) {
			return false
		}
	}
	if i.RecipientPriorAttempts != nil && (*i.RecipientPriorAttempts < 0 || *i.RecipientPriorAttempts >= s.Attempts24h) {
		return false
	}
	if i.Ready == nil || i.Sending == nil || i.Unknown == nil {
		return i.Ready == nil && i.Sending == nil && i.Unknown == nil
	}
	return *i.Ready >= 0 && *i.Ready <= 10000 && *i.Sending >= 0 && *i.Sending <= 10000 && *i.Unknown >= 0 && *i.Unknown <= 10000 && *i.Ready+*i.Sending+*i.Unknown <= 10000
}

type RuleReason struct {
	ID      string `json:"id"`
	Feature string `json:"feature"`
	Group   string `json:"group"`
	Status  string `json:"status"`
	Matched *bool  `json:"matched"`
	Reason  string `json:"reason"`
	Points  int    `json:"points"`
}

type RuleGroupPoints struct {
	Group  string `json:"group"`
	Max    int    `json:"max"`
	Cap    int    `json:"cap"`
	Points int    `json:"points"`
}

type CandidateEvidence struct {
	SchemaVersion string            `json:"schemaVersion"`
	Version       string            `json:"version"`
	Digest        string            `json:"sha256"`
	AsOf          time.Time         `json:"asOf"`
	Status        string            `json:"status"`
	KnownScore    int               `json:"knownScore"`
	Score         *int              `json:"score"`
	WouldAction   string            `json:"wouldAction"`
	Monitor       int               `json:"monitorThreshold"`
	Block         int               `json:"blockThreshold"`
	Groups        []RuleGroupPoints `json:"groups"`
	Rules         []RuleReason      `json:"rules"`
}

func (i RuleInput) matches(rule CandidateRule) (bool, bool) {
	var value int64
	var median *int64
	switch rule.Feature {
	case "AMOUNT_MEDIAN_BPS":
		median = &i.Median
	case "AMOUNT_PROFILE_30_BPS":
		median = i.Profile30Median
	case "AMOUNT_PROFILE_90_BPS":
		median = i.Profile90Median
	case "AMOUNT_BEHAVIOR_P90_30_BPS":
		median = i.Behavior30P90
	case "FLOW_INCOMING_5M_LAK", "FLOW_PROJECTED_TURNOVER_5M_BPS":
		text := i.FlowIncoming5mLak
		if rule.Feature == "FLOW_PROJECTED_TURNOVER_5M_BPS" {
			text = i.FlowTurnover5mBps
		}
		if text == nil {
			return false, false
		}
		amount, _ := new(big.Int).SetString(*text, 10)
		return amount.Cmp(big.NewInt(rule.Threshold)) >= 0, true
	case "GRAPH_FAN_IN_24H", "GRAPH_FAN_OUT_24H", "GRAPH_CYCLES_3_24H":
		count := map[string]*int{"GRAPH_FAN_IN_24H": i.GraphFanIn, "GRAPH_FAN_OUT_24H": i.GraphFanOut, "GRAPH_CYCLES_3_24H": i.GraphCycles}[rule.Feature]
		if count == nil {
			return false, false
		}
		value = int64(*count)
	case "ATTEMPTS_1M":
		value = int64(i.Signals.Attempts1m)
	case "ATTEMPTS_5M":
		value = int64(i.Attempts)
	case "ATTEMPTS_10M":
		value = int64(i.Signals.Attempts10m)
	case "ATTEMPTS_1H":
		value = int64(i.Signals.Attempts1h)
	case "ATTEMPTS_24H":
		value = int64(i.Signals.Attempts24h)
	case "DISTINCT_RECIPIENTS_5M":
		value = int64(i.Signals.DistinctRecipients5m)
	case "RECIPIENT_UNSEEN_24H":
		if i.RecipientPriorAttempts == nil {
			return false, false
		}
		return *i.RecipientPriorAttempts == 0, true
	default:
		count := map[string]*int{"READY_COUNT": i.Ready, "SENDING_COUNT": i.Sending, "UNKNOWN_COUNT": i.Unknown}[rule.Feature]
		if count == nil {
			return false, false
		}
		value = int64(*count)
	}
	if ruleGroup(rule.Feature) == "AMOUNT" {
		if median == nil {
			return false, false
		}
		left := new(big.Int).Mul(big.NewInt(i.Amount), big.NewInt(10000))
		right := new(big.Int).Mul(big.NewInt(*median), big.NewInt(rule.Threshold))
		return left.Cmp(right) >= 0, true
	}
	return value >= rule.Threshold, true
}

func (c *RuleCatalog) Evaluate(input RuleInput, now time.Time) (*CandidateEvidence, error) {
	if err := c.Scope(input.Member, input.Service, now); err != nil {
		return nil, err
	}
	if !input.valid(now) {
		return nil, errors.New("invalid synthetic candidate feature input")
	}
	r := &CandidateEvidence{SchemaVersion: RuleVersion, Version: c.document.Version, Digest: c.digest, AsOf: input.AsOf.UTC(), Status: "COMPLETE", WouldAction: "UNAVAILABLE", Monitor: c.document.Monitor, Block: c.document.Block,
		Groups: []RuleGroupPoints{{Group: "AMOUNT", Cap: 60}, {Group: "VELOCITY", Cap: 40}, {Group: "RECIPIENT", Cap: 20}, {Group: "UNRESOLVED", Cap: 40}}}
	for _, rule := range c.document.Rules {
		matched, available := input.matches(rule)
		reason := RuleReason{ID: rule.ID, Feature: rule.Feature, Group: ruleGroup(rule.Feature), Status: "AVAILABLE", Reason: "BELOW_THRESHOLD"}
		if !available {
			r.Status, reason.Status, reason.Reason = "INCOMPLETE", "UNAVAILABLE", "REQUIRED_INPUT_UNAVAILABLE"
		} else {
			reason.Matched = &matched
			if matched {
				reason.Reason, reason.Points = "THRESHOLD_MET", rule.Points
				for n := range r.Groups {
					if r.Groups[n].Group == reason.Group {
						r.Groups[n].Max = max(r.Groups[n].Max, rule.Points)
					}
				}
			}
		}
		r.Rules = append(r.Rules, reason)
	}
	for n := range r.Groups {
		r.Groups[n].Points = min(r.Groups[n].Max, r.Groups[n].Cap)
		r.KnownScore += r.Groups[n].Points
	}
	r.KnownScore = min(100, r.KnownScore)
	if r.Status == "COMPLETE" {
		score := r.KnownScore
		r.Score, r.WouldAction = &score, "ALLOW"
		if score >= r.Block {
			r.WouldAction = "BLOCK"
		} else if score >= r.Monitor {
			r.WouldAction = "MONITOR"
		}
	}
	return r, nil
}

// EvaluateBatch is the bounded credential-free replay entry point used by the worker.
func (c *RuleCatalog) EvaluateBatch(body []byte, now time.Time) ([]*CandidateEvidence, error) {
	var request struct {
		Rows []RuleInput `json:"rows"`
	}
	if len(body) > 1<<20 || decodeControl(body, &request) != nil || request.Rows == nil || len(request.Rows) > 256 {
		return nil, errors.New("invalid or oversized synthetic rule replay")
	}
	result := make([]*CandidateEvidence, 0, len(request.Rows))
	for _, input := range request.Rows {
		row, err := c.Evaluate(input, now)
		if err != nil {
			return nil, err
		}
		result = append(result, row)
	}
	return result, nil
}
