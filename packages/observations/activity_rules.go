package observations

import (
	"crypto/sha256"
	"encoding/hex"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const ActivityRulesContract = "lmps-member-volume-rules-v1"

var activityCountPattern = regexp.MustCompile(`^(0|[1-9][0-9]{0,37})$`)

type activityRule struct {
	ID               string `json:"id"`
	Member           string `json:"member"`
	Direction        string `json:"direction"`
	Minutes          int    `json:"minutes"`
	MinSourceRecords string `json:"minSourceRecords"`
}

func (v *activityRule) UnmarshalJSON(data []byte) error {
	type plain activityRule
	return decodeClosed(data, (*plain)(v), true)
}

type activityRulesDocument struct {
	SchemaVersion string         `json:"schemaVersion"`
	Mode          string         `json:"mode"`
	Configuration string         `json:"configuration"`
	Version       string         `json:"version"`
	EvidenceRef   string         `json:"evidenceRef"`
	IssuedAt      time.Time      `json:"issuedAt"`
	ExpiresAt     time.Time      `json:"expiresAt"`
	Members       []string       `json:"members"`
	Rules         []activityRule `json:"rules"`
}

// ActivityRules is an immutable operator declaration, not a financial-risk policy.
type ActivityRules struct {
	document activityRulesDocument
	digest   string
	raw      string
}

func loadActivityRules(path string, c *Configuration, at time.Time) (*ActivityRules, error) {
	if path == "" {
		return nil, nil
	}
	data, err := privateFile(path, 65536)
	if err != nil {
		return nil, failure("ACTIVITY_RULES_FILE_UNAVAILABLE")
	}
	rules, err := ParseActivityRules(data, c.Mode, c.id, c.Members, at)
	if err != nil {
		return nil, err
	}
	if rules.document.ExpiresAt.After(c.ExpiresAt) {
		return nil, failure("ACTIVITY_RULES_EXCEED_OBSERVATION_SCOPE")
	}
	return rules, nil
}

func ParseActivityRules(data []byte, mode, configuration string, members []string, at time.Time) (*ActivityRules, error) {
	var d activityRulesDocument
	invalid := failure("INVALID_ACTIVITY_RULES")
	if decodeClosed(data, &d, true) != nil || d.SchemaVersion != ActivityRulesContract || d.Mode != mode ||
		(mode != "SYNTHETIC" && mode != "OBSERVATION_SHADOW") || d.Configuration != configuration ||
		len(configuration) != 64 || !namePattern.MatchString(d.Version) ||
		!validText(d.EvidenceRef, 256) || strings.TrimSpace(d.EvidenceRef) == "" ||
		d.IssuedAt.IsZero() || at.Before(d.IssuedAt) || !at.Before(d.ExpiresAt) ||
		d.ExpiresAt.Sub(d.IssuedAt) > 24*time.Hour || len(d.Members) == 0 || len(d.Members) > 100 ||
		len(d.Rules) == 0 || len(d.Rules) > 100 {
		return nil, invalid
	}
	if _, err := hex.DecodeString(configuration); err != nil {
		return nil, invalid
	}
	if mode == "SYNTHETIC" && (!strings.HasPrefix(d.Version, "SIM-") || !strings.HasPrefix(d.EvidenceRef, "SIM-")) {
		return nil, invalid
	}
	scope := map[string]bool{}
	for _, member := range d.Members {
		allowed := false
		for _, m := range members {
			allowed = allowed || member == m
		}
		if scope[member] || !allowed || !validText(member, 1024) || mode == "SYNTHETIC" && !strings.HasPrefix(member, "SIM-") {
			return nil, invalid
		}
		scope[member] = true
	}
	ids, metrics := map[string]bool{}, map[string]bool{}
	for _, rule := range d.Rules {
		key := rule.Member + "\x00" + rule.Direction + "\x00" + strconv.Itoa(rule.Minutes)
		if !namePattern.MatchString(rule.ID) || ids[rule.ID] || metrics[key] || !scope[rule.Member] ||
			(rule.Direction != "INCOMING" && rule.Direction != "OUTGOING") ||
			(rule.Minutes != 1 && rule.Minutes != 5 && rule.Minutes != 60) ||
			!activityCountPattern.MatchString(rule.MinSourceRecords) || rule.MinSourceRecords == "0" ||
			mode == "SYNTHETIC" && !strings.HasPrefix(rule.ID, "SIM-") {
			return nil, invalid
		}
		ids[rule.ID], metrics[key] = true, true
	}
	h := sha256.Sum256(data)
	return &ActivityRules{document: d, digest: hex.EncodeToString(h[:]), raw: string(data)}, nil
}

type ActivityRuleResult struct {
	ID               string    `json:"id"`
	Member           string    `json:"member"`
	Direction        string    `json:"direction"`
	Minutes          int       `json:"minutes"`
	StartUTC         time.Time `json:"startUtc"`
	EndUTC           time.Time `json:"endUtc"`
	State            string    `json:"state"`
	SourceRecords    *string   `json:"sourceRecords"`
	MinSourceRecords string    `json:"minSourceRecords"`
}

type ActivityRuleEvaluation struct {
	Contract           string               `json:"activityRulesContract"`
	RuleSetState       string               `json:"ruleSetState"`
	RuleVersion        string               `json:"ruleVersion,omitempty"`
	RuleSHA256         string               `json:"ruleSha256,omitempty"`
	Configuration      string               `json:"configuration"`
	EvaluatedAt        time.Time            `json:"evaluatedAt"`
	WindowBasis        string               `json:"windowBasis"`
	CountBasis         string               `json:"countBasis"`
	TimeBasis          string               `json:"timeBasis"`
	Coverage           string               `json:"coverage"`
	EvaluationComplete bool                 `json:"evaluationComplete"`
	EvaluatedRules     int                  `json:"evaluatedRules"`
	WarmingRules       int                  `json:"warmingRules"`
	MatchedRules       int                  `json:"matchedRules"`
	Results            []ActivityRuleResult `json:"results"`
}

// EvaluateActivityRules compares source-record counts only; it never calls a detector or dispatches.
func EvaluateActivityRules(batch ActivityReport, rules *ActivityRules) (ActivityRuleEvaluation, error) {
	r := ActivityRuleEvaluation{Contract: ActivityRulesContract, RuleSetState: "NO_RULESET", Configuration: batch.Configuration,
		EvaluatedAt: batch.SnapshotAt.UTC(), WindowBasis: batch.WindowBasis, CountBasis: batch.Runtime.CountBasis,
		TimeBasis: batch.Runtime.TimeBasis, Coverage: batch.Runtime.Coverage, Results: []ActivityRuleResult{}}
	invalid := failure("INVALID_ACTIVITY_RULE_INPUT")
	if err := validateActivityStatus(batch.Runtime); err != nil {
		return ActivityRuleEvaluation{}, err
	}
	if !batch.Runtime.Ready || batch.Runtime.CaptureStartedAt == nil || batch.SnapshotAt.IsZero() ||
		batch.Runtime.CaptureStartedAt.After(batch.SnapshotAt) ||
		batch.Runtime.Contract != ActivityContract || batch.WindowBasis != "COMPLETED_UTC_MINUTES" ||
		batch.Runtime.CountBasis != "DISTINCT_DATABASE_SOURCE_KEY" || batch.Runtime.TimeBasis != "FIRST_PREPARATION_UTC" ||
		batch.Runtime.Coverage != "NEW_SOURCE_KEYS_AFTER_CAPTURE" || len(batch.Windows) != 3 {
		return ActivityRuleEvaluation{}, invalid
	}
	windows := map[int]ActivityWindow{}
	members := map[string]bool{}
	for _, w := range batch.Windows {
		if _, exists := windows[w.Minutes]; exists || (w.Minutes != 1 && w.Minutes != 5 && w.Minutes != 60) ||
			!w.EndUTC.Equal(batch.SnapshotAt.UTC().Truncate(time.Minute)) || !w.StartUTC.Equal(w.EndUTC.Add(-time.Duration(w.Minutes)*time.Minute)) ||
			w.CaptureCoversWindow != !batch.Runtime.CaptureStartedAt.After(w.StartUTC) ||
			!activityCountPattern.MatchString(w.SourceRecords) || len(w.Members) == 0 || len(w.Members) > 100 {
			return ActivityRuleEvaluation{}, invalid
		}
		seen := map[string]bool{}
		incoming, outgoing := new(big.Int), new(big.Int)
		for _, m := range w.Members {
			if seen[m.Member] || !validText(m.Member, 1024) || !activityCountPattern.MatchString(m.Incoming) || !activityCountPattern.MatchString(m.Outgoing) {
				return ActivityRuleEvaluation{}, invalid
			}
			seen[m.Member] = true
			i, _ := new(big.Int).SetString(m.Incoming, 10)
			o, _ := new(big.Int).SetString(m.Outgoing, 10)
			incoming.Add(incoming, i)
			outgoing.Add(outgoing, o)
		}
		if incoming.String() != w.SourceRecords || outgoing.String() != w.SourceRecords {
			return ActivityRuleEvaluation{}, invalid
		}
		if len(windows) == 0 {
			members = seen
		} else {
			if len(seen) != len(members) {
				return ActivityRuleEvaluation{}, invalid
			}
			for member := range seen {
				if !members[member] {
					return ActivityRuleEvaluation{}, invalid
				}
			}
		}
		windows[w.Minutes] = w
	}
	for _, widths := range [][2]int{{1, 5}, {5, 60}} {
		short, long := windows[widths[0]], windows[widths[1]]
		for _, a := range short.Members {
			for _, b := range long.Members {
				if a.Member == b.Member {
					ai, _ := new(big.Int).SetString(a.Incoming, 10)
					bi, _ := new(big.Int).SetString(b.Incoming, 10)
					ao, _ := new(big.Int).SetString(a.Outgoing, 10)
					bo, _ := new(big.Int).SetString(b.Outgoing, 10)
					if ai.Cmp(bi) > 0 || ao.Cmp(bo) > 0 {
						return ActivityRuleEvaluation{}, invalid
					}
				}
			}
		}
	}
	if rules == nil {
		return r, nil
	}
	d := rules.document
	if d.Configuration != batch.Configuration || batch.SnapshotAt.Before(d.IssuedAt) || !batch.SnapshotAt.Before(d.ExpiresAt) {
		return ActivityRuleEvaluation{}, failure("ACTIVITY_RULES_SCOPE_OR_TIME_UNAVAILABLE")
	}
	for _, member := range d.Members {
		if !members[member] {
			return ActivityRuleEvaluation{}, invalid
		}
	}
	r.RuleSetState, r.RuleVersion, r.RuleSHA256 = "DECLARED", d.Version, rules.digest
	for _, rule := range d.Rules {
		w := windows[rule.Minutes]
		result := ActivityRuleResult{ID: rule.ID, Member: rule.Member, Direction: rule.Direction, Minutes: rule.Minutes,
			StartUTC: w.StartUTC.UTC(), EndUTC: w.EndUTC.UTC(), State: "WARMING_UP", MinSourceRecords: rule.MinSourceRecords}
		if !w.CaptureCoversWindow {
			r.WarmingRules++
		} else {
			for _, m := range w.Members {
				if m.Member == rule.Member {
					value := m.Outgoing
					if rule.Direction == "INCOMING" {
						value = m.Incoming
					}
					result.SourceRecords = &value
					actual, _ := new(big.Int).SetString(value, 10)
					threshold, _ := new(big.Int).SetString(rule.MinSourceRecords, 10)
					result.State = "NO_MATCH"
					if actual.Cmp(threshold) >= 0 {
						result.State = "MATCH"
						r.MatchedRules++
					}
					break
				}
			}
			r.EvaluatedRules++
		}
		r.Results = append(r.Results, result)
	}
	r.EvaluationComplete = r.WarmingRules == 0
	return r, nil
}
