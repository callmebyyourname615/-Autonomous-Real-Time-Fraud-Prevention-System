package sandbox

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const Score100AlertVersion = "synthetic-score100-alert-v1"

// RiskAlert contains only retained decision metadata, never a payment body or account.
type RiskAlert struct {
	SchemaVersion  string    `json:"schemaVersion"`
	EventID        string    `json:"eventId"`
	RequestID      string    `json:"requestId"`
	Member         string    `json:"member"`
	Service        string    `json:"service"`
	Score          int       `json:"score"`
	RuleVersion    string    `json:"ruleVersion"`
	RuleDigest     string    `json:"ruleSha256"`
	FeatureVersion string    `json:"featureVersion"`
	ModelVersion   string    `json:"modelVersion"`
	DecidedAt      time.Time `json:"decidedAt"`
	Reasons        []string  `json:"reasons"`
}

// Score100Alert uses the immutable candidate, independently of effective OFF/ALLOW/0.
func Score100Alert(member, service string, decision Result) (*RiskAlert, error) {
	if decision.Evidence == nil || decision.Evidence.Candidate == nil {
		return nil, nil
	}
	c := decision.Evidence.Candidate
	if c.Status == "INCOMPLETE" && c.Score == nil && c.WouldAction == "UNAVAILABLE" {
		return nil, nil
	}
	invalid := errors.New("invalid retained score100 candidate evidence")
	digest, err := hex.DecodeString(c.Digest)
	if err != nil || len(digest) != 32 || c.Digest != strings.ToLower(c.Digest) ||
		c.SchemaVersion != RuleVersion || !syntheticID.MatchString(c.Version) || c.Status != "COMPLETE" ||
		c.Score == nil || *c.Score < 0 || *c.Score > 100 || c.KnownScore != *c.Score ||
		c.Monitor < 1 || c.Block <= c.Monitor || c.Block > 100 || !c.AsOf.Equal(decision.DecidedAt) ||
		len(c.Rules) < 1 || len(c.Rules) > 64 || len(c.Groups) != 4 {
		return nil, invalid
	}
	groups := []RuleGroupPoints{{Group: "AMOUNT", Cap: 60}, {Group: "VELOCITY", Cap: 40}, {Group: "RECIPIENT", Cap: 20}, {Group: "UNRESOLVED", Cap: 40}}
	seen := map[string]bool{}
	reasons := []string{}
	for _, r := range c.Rules {
		if !syntheticID.MatchString(r.ID) || seen[r.ID] || ruleGroup(r.Feature) == "" ||
			r.Group != ruleGroup(r.Feature) || r.Status != "AVAILABLE" || r.Matched == nil {
			return nil, invalid
		}
		seen[r.ID] = true
		if *r.Matched {
			if r.Reason != "THRESHOLD_MET" || r.Points < 1 || r.Points > 100 {
				return nil, invalid
			}
			reasons = append(reasons, r.ID)
			for n := range groups {
				if groups[n].Group == r.Group {
					groups[n].Max = max(groups[n].Max, r.Points)
				}
			}
		} else if r.Points != 0 || r.Reason != "BELOW_THRESHOLD" {
			return nil, invalid
		}
	}
	score := 0
	for n := range groups {
		groups[n].Points = min(groups[n].Max, groups[n].Cap)
		if groups[n] != c.Groups[n] {
			return nil, invalid
		}
		score += groups[n].Points
	}
	score = min(score, 100)
	action := "ALLOW"
	if score >= c.Block {
		action = "BLOCK"
	} else if score >= c.Monitor {
		action = "MONITOR"
	}
	if score != *c.Score || c.WouldAction != action {
		return nil, invalid
	}
	if score != 100 {
		return nil, nil
	}
	a := &RiskAlert{SchemaVersion: Score100AlertVersion, EventID: decision.RequestID + ":decision",
		RequestID: decision.RequestID, Member: member, Service: service, Score: 100,
		RuleVersion: c.Version, RuleDigest: c.Digest, FeatureVersion: decision.FeatureVersion,
		ModelVersion: decision.ModelVersion, DecidedAt: decision.DecidedAt.UTC(), Reasons: reasons}
	if decision.Mode != "SYNTHETIC" || decision.PolicyMode != "OFF" || decision.Action != "ALLOW" || a.validate() != nil {
		return nil, invalid
	}
	return a, nil
}

func (a RiskAlert) validate() error {
	digest, err := hex.DecodeString(a.RuleDigest)
	if a.SchemaVersion != Score100AlertVersion || !syntheticID.MatchString(a.RequestID) ||
		a.EventID != a.RequestID+":decision" || !syntheticID.MatchString(a.Member) || a.Service != "SIM-TRANSFER" ||
		a.Score != 100 || !syntheticID.MatchString(a.RuleVersion) || err != nil || len(digest) != 32 ||
		a.RuleDigest != strings.ToLower(a.RuleDigest) || a.FeatureVersion != "synthetic-velocity-v1" ||
		a.ModelVersion != "synthetic-median-v1" || a.DecidedAt.IsZero() || len(a.Reasons) == 0 || len(a.Reasons) > 64 {
		return errors.New("invalid score100 alert context")
	}
	seen := map[string]bool{}
	for _, reason := range a.Reasons {
		if !syntheticID.MatchString(reason) || seen[reason] {
			return errors.New("invalid score100 alert reason")
		}
		seen[reason] = true
	}
	return nil
}

func (a RiskAlert) Message() (string, error) {
	if err := a.validate(); err != nil {
		return "", err
	}
	return fmt.Sprintf("[HIGH RISK - ALERT ONLY]\nRisk score: 100/100\nRequest: %s\nReasons: %s\nDecision time: %s\nAction: Notify staff for investigation; no automatic score-based block.",
		a.RequestID, strings.Join(a.Reasons, ", "), a.DecidedAt.UTC().Format(time.RFC3339Nano)), nil
}

func retainRiskAlert(ctx context.Context, tx pgx.Tx, member, service string, result Result) error {
	a, err := Score100Alert(member, service, result)
	if err != nil || a == nil {
		return err
	}
	body, err := json.Marshal(a)
	if err != nil {
		return err
	}
	message, err := a.Message()
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO sandbox.score100_alerts(event_id,request_id,member,decided_at,context,message)
	 VALUES($1,$2,$3,$4,$5,$6)`, a.EventID, a.RequestID, a.Member, a.DecidedAt, body, message)
	return err
}

// ReceiveRiskAlert retains a local receipt; it never claims delivery to WhatsApp.
func (s Store) ReceiveRiskAlert(ctx context.Context, a RiskAlert) error {
	message, err := a.Message()
	if err != nil {
		return err
	}
	body, err := json.Marshal(a)
	if err != nil {
		return err
	}
	var retained bool
	err = s.Pool.QueryRow(ctx, `SELECT sandbox.receive_score100_alert($1,$2,$3)`, a.EventID, body, message).Scan(&retained)
	if err != nil {
		return err
	}
	if !retained {
		return errors.New("score100 alert receipt conflict")
	}
	return nil
}

type AlertQuery struct {
	Member      string    `json:"member"`
	From        time.Time `json:"from"`
	Until       time.Time `json:"until"`
	RequestedAt time.Time `json:"requestedAt"`
}

type AlertItem struct {
	Alert        RiskAlert  `json:"alert"`
	LocalReceipt *time.Time `json:"localReceiptAt"`
	Delivery     string     `json:"delivery"`
	QueueState   string     `json:"queueState"`
	Attempts     int        `json:"attempts"`
	NextAttempt  time.Time  `json:"nextAttemptAt"`
}

func (h *ControlHandler) alertInquiry(w http.ResponseWriter, r *http.Request, ctx context.Context, body []byte) {
	var q AlertQuery
	if decodeControl(body, &q) != nil || !syntheticID.MatchString(q.Member) ||
		!validRequestTime(q.RequestedAt, h.payment.now()) || q.From.IsZero() ||
		!q.Until.After(q.From) || q.Until.Sub(q.From) > 24*time.Hour {
		http.Error(w, "Invalid bounded alert query", 400)
		return
	}
	if _, ok := verifiedSignature(h.payment.keys[q.Member], body, r.Header.Get("X-SIM-Signature")); !ok {
		http.Error(w, "Alert signature required", 401)
		return
	}
	if !h.payment.store.Score100Alerts {
		http.Error(w, "Score100 alerts are disabled", 503)
		return
	}
	rows, err := h.payment.store.Pool.Query(ctx, `SELECT a.context,r.received_at,o.attempts,o.next_attempt_at,
	 o.quarantined_at IS NOT NULL,(o.lease_expires_at>clock_timestamp()) IS TRUE
	 FROM sandbox.score100_alerts a JOIN sandbox.mock_outbox o USING(event_id)
	 LEFT JOIN sandbox.score100_alert_receipts r USING(event_id)
	 WHERE a.member=$1 AND a.decided_at >= $2 AND a.decided_at < $3
	 ORDER BY a.decided_at,a.event_id LIMIT 51`, q.Member, q.From, q.Until)
	if err != nil {
		http.Error(w, "Alert query unavailable", 503)
		return
	}
	defer rows.Close()
	items := []AlertItem{}
	truncated := false
	for rows.Next() {
		if len(items) == 50 {
			truncated = true
			break
		}
		var item AlertItem
		var data []byte
		var quarantined, leased bool
		if rows.Scan(&data, &item.LocalReceipt, &item.Attempts, &item.NextAttempt, &quarantined, &leased) != nil || decodeControl(data, &item.Alert) != nil || item.Alert.validate() != nil || item.Alert.Member != q.Member {
			http.Error(w, "Alert query unavailable", 503)
			return
		}
		item.Delivery = "UNCONFIGURED"
		item.QueueState = "PENDING"
		switch {
		case item.LocalReceipt != nil:
			item.QueueState = "LOCAL_RECEIPT"
		case quarantined:
			item.QueueState = "QUARANTINED"
		case leased:
			item.QueueState = "LEASED"
		}
		items = append(items, item)
	}
	if rows.Err() != nil {
		http.Error(w, "Alert query unavailable", 503)
		return
	}
	h.payment.writeSigned(w, struct {
		Mode      string      `json:"mode"`
		Query     AlertQuery  `json:"query"`
		Items     []AlertItem `json:"items"`
		Truncated bool        `json:"truncated"`
	}{"SYNTHETIC", q, items, truncated}, 200)
}
