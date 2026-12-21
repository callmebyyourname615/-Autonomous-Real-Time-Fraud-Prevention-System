package sandbox

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

type AlertDelivery struct {
	ID          string    `json:"deliveryId"`
	EventID     string    `json:"eventId"`
	Member      string    `json:"member"`
	Destination string    `json:"destination"`
	Revision    int64     `json:"revision"`
	Alert       RiskAlert `json:"alert"`
	owner       string
}

type AlertDeliveryResult struct {
	State     string
	Reference *string
	Proof     *string
}

type CaseAlertDelivery func(context.Context, AlertDelivery, bool) AlertDeliveryResult

func (s Store) CheckAlertDeliveryStorage(ctx context.Context, expected []string) error {
	if s.Pool == nil || len(expected) < 1 || len(expected) > 100 {
		return errors.New("explicit alert delivery member scope required")
	}
	wanted := slices.Clone(expected)
	slices.Sort(wanted)
	for n, member := range wanted {
		if !syntheticID.MatchString(member) || (n > 0 && wanted[n-1] == member) {
			return errors.New("invalid alert delivery scope")
		}
	}
	var members []string
	var allowed bool
	err := s.Pool.QueryRow(ctx, `SELECT sandbox.alert_delivery_actor(),
	 sandbox.alert_delivery_version()='synthetic-alert-delivery-v2'
	 AND
	 has_function_privilege(current_user,'sandbox.claim_alert_delivery(text,boolean)','EXECUTE')
	 AND has_function_privilege(current_user,'sandbox.finish_alert_delivery(text,text,bigint,text,text,text)','EXECUTE')
	 AND NOT has_function_privilege(current_user,'sandbox.alert_delivery_operation(text,jsonb)','EXECUTE')`).Scan(&members, &allowed)
	slices.Sort(members)
	if err != nil || !allowed || !slices.Equal(members, wanted) {
		return errors.New("alert delivery scope or permissions unavailable")
	}
	return nil
}

// Sending and lookup are separate passes. An expired send lease is lookup-only.
func (s Store) RunAlertDeliveries(ctx context.Context, deliver CaseAlertDelivery) {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			for _, lookup := range []bool{false, true} {
				attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
				start := time.Now()
				err := s.deliverAlert(attempt, deliver, lookup)
				cancel()
				s.observe("alert_delivery", time.Since(start), err != nil)
				if err != nil && ctx.Err() == nil {
					slog.Warn("alert_delivery_unavailable")
				}
			}
		}
	}
}

func (s Store) deliverAlert(ctx context.Context, deliver CaseAlertDelivery, lookup bool) error {
	if deliver == nil {
		return errors.New("case alert transport is required")
	}
	j := AlertDelivery{owner: "SIM-" + rand.Text()}
	var raw []byte
	err := s.Pool.QueryRow(ctx, `SELECT id,event_id,member,destination,revision,context FROM sandbox.claim_alert_delivery($1,$2)`,
		j.owner, lookup).Scan(&j.ID, &j.EventID, &j.Member, &j.Destination, &j.Revision, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if decodeControl(raw, &j.Alert) != nil || j.Alert.validate() != nil || j.Member != j.Alert.Member || j.EventID != j.Alert.EventID ||
		!syntheticID.MatchString(j.Destination) || j.ID != j.EventID+"@"+j.Destination || j.Revision < 1 {
		return errors.New("retained alert delivery context invalid")
	}
	result := deliver(ctx, j, lookup)
	if result.State != "DELIVERED" && result.State != "FAILED" && result.State != "UNKNOWN" {
		return errors.New("invalid alert delivery result")
	}
	if lookup && result.State == "FAILED" {
		result = AlertDeliveryResult{State: "UNKNOWN"}
	}
	var retained bool
	err = s.Pool.QueryRow(ctx, `SELECT sandbox.finish_alert_delivery($1,$2,$3,$4,$5,$6)`,
		j.ID, j.owner, j.Revision, result.State, result.Reference, result.Proof).Scan(&retained)
	if err != nil {
		return err // A lost receipt leaves a lease for lookup; it never requeues a send.
	}
	if !retained {
		return errors.New("alert delivery receipt unavailable")
	}
	return nil
}

func (h *ControlHandler) alertDeliveryInquiry(w http.ResponseWriter, r *http.Request, ctx context.Context, body []byte) {
	var q AlertQuery
	if decodeControl(body, &q) != nil || !syntheticID.MatchString(q.Member) || !validRequestTime(q.RequestedAt, h.payment.now()) ||
		q.From.IsZero() || !q.Until.After(q.From) || q.Until.Sub(q.From) > 24*time.Hour {
		http.Error(w, "Invalid bounded alert delivery query", 400)
		return
	}
	if _, ok := verifiedSignature(h.payment.keys[q.Member], body, r.Header.Get("X-SIM-Signature")); !ok {
		http.Error(w, "Alert signature required", 401)
		return
	}
	if !h.payment.store.AlertDeliveries {
		http.Error(w, "Alert delivery inquiry unavailable", 503)
		return
	}
	var result json.RawMessage
	if err := h.payment.store.Pool.QueryRow(ctx, `SELECT sandbox.alert_delivery_inquiry($1,$2,$3)`, q.Member, q.From, q.Until).Scan(&result); err != nil || len(result) > 1<<20 {
		http.Error(w, "Alert delivery inquiry unavailable", 503)
		return
	}
	h.payment.writeSigned(w, struct {
		Mode   string          `json:"mode"`
		Query  AlertQuery      `json:"query"`
		Result json.RawMessage `json:"result"`
	}{"SYNTHETIC", q, result}, 200)
}
