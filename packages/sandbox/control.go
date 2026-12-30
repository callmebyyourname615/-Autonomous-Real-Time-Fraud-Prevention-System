package sandbox

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

type ReconciliationActor struct {
	Key     *rsa.PublicKey
	Members []string
}

type ControlHandler struct {
	payment                 *MockHandler
	reconciler              Store
	authorities             map[string]ReconciliationActor
	operators               map[string]*rsa.PublicKey
	dispatchOperators       map[string]DispatchOperator
	dispatchAdmission       chan struct{}
	dispatchStatusAdmission chan struct{}
}

func NewControlHandler(payment *MockHandler, reconciler Store, authorities map[string]ReconciliationActor,
	operators map[string]*rsa.PublicKey) (*ControlHandler, error) {
	if payment == nil || payment.signer == nil || reconciler.Pool == nil || len(authorities) == 0 || len(operators) == 0 {
		return nil, errors.New("synthetic controls require reconciliation storage and separate authorities")
	}
	for actor, authority := range authorities {
		if !syntheticID.MatchString(actor) || !validRSAKey(authority.Key) || len(authority.Members) == 0 {
			return nil, errors.New("invalid synthetic reconciliation authority")
		}
		if authority.Key.Equal(payment.signer.Public()) {
			return nil, errors.New("reconciliation cannot reuse the response signing key")
		}
		for _, memberKey := range payment.keys {
			if authority.Key.Equal(memberKey) {
				return nil, errors.New("reconciliation requires a separate signing key")
			}
		}
		for _, member := range authority.Members {
			if payment.keys[member] == nil {
				return nil, errors.New("reconciliation scope requires a registered member")
			}
		}
	}
	for actor, key := range operators {
		if !syntheticID.MatchString(actor) || !validRSAKey(key) {
			return nil, errors.New("invalid synthetic metrics authority")
		}
		if key.Equal(payment.signer.Public()) {
			return nil, errors.New("metrics requires a separate signing key")
		}
		for _, memberKey := range payment.keys {
			if key.Equal(memberKey) {
				return nil, errors.New("metrics cannot reuse a payment key")
			}
		}
		for _, authority := range authorities {
			if key.Equal(authority.Key) {
				return nil, errors.New("metrics cannot reuse a reconciliation key")
			}
		}
	}
	return &ControlHandler{payment: payment, reconciler: reconciler, authorities: authorities, operators: operators,
		dispatchAdmission: make(chan struct{}, 8), dispatchStatusAdmission: make(chan struct{}, 4)}, nil
}

func verifiedSignature(key *rsa.PublicKey, body []byte, encoded string) ([]byte, bool) {
	if key == nil || len(encoded) > 1400 {
		return nil, false
	}
	signature, err := base64.StdEncoding.DecodeString(encoded)
	digest := sha256.Sum256(body)
	return signature, err == nil && rsa.VerifyPSS(key, crypto.SHA256, digest[:], signature,
		&rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
}

// Control objects reject duplicate keys as well as unknown fields and trailing JSON.
func checkJSONValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, container := token.(json.Delim)
	if !container {
		return nil
	}
	switch delimiter {
	case '{':
		seen := map[string]bool{}
		for decoder.More() {
			token, err := decoder.Token()
			key, ok := token.(string)
			if err != nil || !ok || seen[key] {
				return errors.New("duplicate JSON field")
			}
			seen[key] = true
			if err := checkJSONValue(decoder); err != nil {
				return err
			}
		}
	case '[':
		for decoder.More() {
			if err := checkJSONValue(decoder); err != nil {
				return err
			}
		}
	default:
		return errors.New("invalid JSON delimiter")
	}
	_, err = decoder.Token()
	return err
}

func decodeControl(body []byte, target any) error {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return errors.New("control body must be an object")
	}
	if err := checkJSONValue(json.NewDecoder(bytes.NewReader(body))); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return errors.New("trailing control data")
	}
	return nil
}

func (h *MockHandler) writeSigned(w http.ResponseWriter, value any, status int) {
	data, err := json.Marshal(value)
	if err != nil {
		http.Error(w, "Mock response unavailable", 503)
		return
	}
	digest := sha256.Sum256(data)
	start := time.Now()
	signature, err := h.signer.Sign(rand.Reader, digest[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256})
	h.store.observe("response_signing", time.Since(start), err != nil)
	if err != nil {
		http.Error(w, "Mock signer unavailable", 503)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-SIM-Signature", base64.StdEncoding.EncodeToString(signature))
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

type Inquiry struct {
	Member      string    `json:"member"`
	Reference   string    `json:"reference"`
	From        time.Time `json:"from"`
	Until       time.Time `json:"until"`
	RequestedAt time.Time `json:"requestedAt"`
}

type TimelineEvent struct {
	EventID string    `json:"eventId"`
	Kind    string    `json:"kind"`
	State   string    `json:"state"`
	KnownAt time.Time `json:"knownAt"`
}

type InquiryItem struct {
	Result
	Timeline []TimelineEvent `json:"timeline"`
}

type InquiryResult struct {
	Mode      string        `json:"mode"`
	Items     []InquiryItem `json:"items"`
	Truncated bool          `json:"truncated"`
}

func (s Store) Inquire(ctx context.Context, q Inquiry) (InquiryResult, error) {
	result := InquiryResult{Mode: "SYNTHETIC", Items: []InquiryItem{}}
	if !syntheticID.MatchString(q.Member) || !syntheticID.MatchString(q.Reference) ||
		q.From.IsZero() || !q.Until.After(q.From) || q.Until.Sub(q.From) > 24*time.Hour {
		return result, errors.New("invalid bounded inquiry")
	}
	// shortcut: reference lives in validated JSON payloads; approve an indexed reference schema before production scale.
	rows, err := s.Pool.Query(ctx, `SELECT r.decision,r.state,
		COALESCE((SELECT jsonb_agg(jsonb_build_object('eventId',e.event_id,'kind',e.kind,'state',e.state,'knownAt',e.known_at)
		ORDER BY e.known_at,e.event_id) FROM sandbox.mock_events e WHERE e.request_id=r.request_id),'[]'::jsonb)
		FROM sandbox.mock_requests r WHERE r.member=$1 AND r.observed_at >= $3 AND r.observed_at < $4
		AND convert_from(r.payload,'UTF8')::jsonb->>'reference'=$2
		ORDER BY r.observed_at,r.request_id LIMIT 51`, q.Member, q.Reference, q.From, q.Until)
	if err != nil {
		return result, err
	}
	defer rows.Close()
	for rows.Next() {
		var item InquiryItem
		var decision, timeline []byte
		var state string
		if err := rows.Scan(&decision, &state, &timeline); err != nil {
			return result, err
		}
		if err := json.Unmarshal(decision, &item.Result); err != nil {
			return result, err
		}
		if err := json.Unmarshal(timeline, &item.Timeline); err != nil {
			return result, err
		}
		item.State = state
		if len(result.Items) == 50 {
			result.Truncated = true
			break
		}
		result.Items = append(result.Items, item)
	}
	return result, rows.Err()
}

type Reconciliation struct {
	Actor       string    `json:"actor"`
	Member      string    `json:"member"`
	RequestID   string    `json:"requestId"`
	EvidenceID  string    `json:"evidenceId"`
	State       string    `json:"state"`
	ReportedAt  time.Time `json:"reportedAt"`
	RequestedAt time.Time `json:"requestedAt"`
}

var ErrOutcomeState = errors.New("reconciliation cannot replace this state")

func (s Store) Reconcile(ctx context.Context, proof Reconciliation, body, signature []byte) error {
	if !syntheticID.MatchString(proof.Actor) || !syntheticID.MatchString(proof.Member) ||
		!syntheticID.MatchString(proof.EvidenceID) || len(proof.RequestID) > 128 || proof.RequestID == "" ||
		(proof.State != "SUCCESS" && proof.State != "FAILED") || proof.ReportedAt.IsZero() ||
		proof.ReportedAt.After(proof.RequestedAt) {
		return errors.New("invalid reconciliation evidence")
	}
	identity := proof
	identity.RequestedAt = time.Time{}
	canonical, _ := json.Marshal(identity)
	digest := sha256.Sum256(canonical)
	fingerprint := hex.EncodeToString(digest[:])
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer rollback(tx)
	// Serialize an evidence ID across requests as well as concurrent retries of one payment.
	lock, _ := json.Marshal([]string{proof.Actor, proof.EvidenceID})
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, string(lock)); err != nil {
		return err
	}
	var previous string
	var decidedAt time.Time
	if err := tx.QueryRow(ctx, `SELECT state,observed_at FROM sandbox.mock_requests WHERE request_id=$1 AND member=$2 FOR UPDATE`,
		proof.RequestID, proof.Member).Scan(&previous, &decidedAt); err != nil {
		return err
	}
	if proof.ReportedAt.Before(decidedAt) {
		return ErrOutcomeState
	}
	var retained string
	err = tx.QueryRow(ctx, `SELECT fingerprint FROM sandbox.mock_reconciliations WHERE actor=$1 AND evidence_id=$2`,
		proof.Actor, proof.EvidenceID).Scan(&retained)
	if err == nil {
		if retained != fingerprint {
			return ErrConflict
		}
		return tx.Commit(ctx)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if previous != "SENDING" && previous != "UNKNOWN" {
		return ErrOutcomeState
	}
	sourceDigest := sha256.Sum256(lock)
	source := "SIM-REC-" + hex.EncodeToString(sourceDigest[:20])
	if err := applyOutcome(ctx, tx, proof.RequestID, previous, proof.State, source); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO sandbox.mock_reconciliations
		(actor,evidence_id,member,request_id,event_id,state,reported_at,fingerprint,payload,signature)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, proof.Actor, proof.EvidenceID, proof.Member,
		proof.RequestID, proof.RequestID+":"+source, proof.State, proof.ReportedAt, fingerprint, body, signature)
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (h *ControlHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost || (r.URL.Path != "/sandbox/alerts/deliveries" && r.URL.Path != "/sandbox/alerts" && r.URL.Path != "/sandbox/inquiry" && r.URL.Path != "/sandbox/reconcile" && r.URL.Path != "/sandbox/recovery" && r.URL.Path != "/sandbox/dispatch/command" && r.URL.Path != "/sandbox/dispatch/status") || r.URL.RawQuery != "" {
		http.NotFound(w, r)
		return
	}
	if h.payment.draining.Load() {
		http.Error(w, "Synthetic core draining", 503)
		return
	}
	controller := http.NewResponseController(w)
	if controller.SetReadDeadline(time.Now().Add(mockBodyTimeout)) != nil {
		http.Error(w, "Control deadline unavailable", 503)
		return
	}
	admission := h.payment.admission
	if r.URL.Path == "/sandbox/dispatch/command" {
		admission = h.dispatchAdmission
	} else if r.URL.Path == "/sandbox/dispatch/status" || r.URL.Path == "/sandbox/alerts" || r.URL.Path == "/sandbox/alerts/deliveries" {
		admission = h.dispatchStatusAdmission
	}
	select {
	case admission <- struct{}{}:
		defer func() { <-admission }()
	default:
		_ = controller.SetReadDeadline(time.Now())
		http.Error(w, "Synthetic handler busy", 503)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8192))
	if err != nil {
		var oversized *http.MaxBytesError
		var timeout net.Error
		status := http.StatusBadRequest
		if errors.As(err, &oversized) {
			status = http.StatusRequestEntityTooLarge
		} else if errors.As(err, &timeout) && timeout.Timeout() {
			status = http.StatusRequestTimeout
		}
		http.Error(w, "Invalid control body", status)
		return
	}
	if controller.SetReadDeadline(time.Time{}) != nil {
		http.Error(w, "Control deadline unavailable", 503)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if r.URL.Path == "/sandbox/alerts/deliveries" {
		h.alertDeliveryInquiry(w, r, ctx, body)
		return
	}
	if r.URL.Path == "/sandbox/alerts" {
		h.alertInquiry(w, r, ctx, body)
		return
	}
	if r.URL.Path == "/sandbox/dispatch/command" {
		h.dispatchCommand(w, r, ctx, body)
		return
	}
	if r.URL.Path == "/sandbox/dispatch/status" {
		h.dispatchStatus(w, r, ctx, body)
		return
	}
	if r.URL.Path == "/sandbox/inquiry" {
		var q Inquiry
		if decodeControl(body, &q) != nil || !validRequestTime(q.RequestedAt, h.payment.now()) ||
			!syntheticID.MatchString(q.Member) || !syntheticID.MatchString(q.Reference) ||
			q.From.IsZero() || !q.Until.After(q.From) || q.Until.Sub(q.From) > 24*time.Hour {
			http.Error(w, "Invalid bounded inquiry", 400)
			return
		}
		if _, ok := verifiedSignature(h.payment.keys[q.Member], body, r.Header.Get("X-SIM-Signature")); !ok {
			http.Error(w, "Signature required", 401)
			return
		}
		result, err := h.payment.store.Inquire(ctx, q)
		if err != nil {
			http.Error(w, "Inquiry unavailable", 503)
			return
		}
		h.payment.writeSigned(w, result, 200)
		return
	}
	if r.URL.Path == "/sandbox/recovery" {
		var q RecoveryQuery
		if decodeControl(body, &q) != nil || !validRequestTime(q.RequestedAt, h.payment.now()) ||
			!syntheticID.MatchString(q.Actor) || !syntheticID.MatchString(q.Member) || q.From.IsZero() ||
			!q.Until.After(q.From) || q.Until.Sub(q.From) > 24*time.Hour {
			http.Error(w, "Invalid recovery query", 400)
			return
		}
		authority := h.authorities[q.Actor]
		if _, ok := verifiedSignature(authority.Key, body, r.Header.Get("X-SIM-Signature")); !ok {
			http.Error(w, "Recovery signature required", 401)
			return
		}
		if !slices.Contains(authority.Members, q.Member) {
			http.Error(w, "Recovery scope denied", 403)
			return
		}
		result, err := h.payment.store.Recovery(ctx, q)
		if err != nil {
			http.Error(w, "Recovery report unavailable", 503)
			return
		}
		h.payment.writeSigned(w, result, 200)
		return
	}
	var proof Reconciliation
	if decodeControl(body, &proof) != nil || !validRequestTime(proof.RequestedAt, h.payment.now()) ||
		!syntheticID.MatchString(proof.Actor) || !syntheticID.MatchString(proof.Member) ||
		!syntheticID.MatchString(proof.EvidenceID) || proof.RequestID == "" || len(proof.RequestID) > 128 ||
		(proof.State != "SUCCESS" && proof.State != "FAILED") || proof.ReportedAt.IsZero() || proof.ReportedAt.After(proof.RequestedAt) {
		http.Error(w, "Invalid reconciliation", 400)
		return
	}
	authority := h.authorities[proof.Actor]
	signature, ok := verifiedSignature(authority.Key, body, r.Header.Get("X-SIM-Signature"))
	if !ok {
		http.Error(w, "Reconciliation signature required", 401)
		return
	}
	if !slices.Contains(authority.Members, proof.Member) {
		http.Error(w, "Reconciliation scope denied", 403)
		return
	}
	err = h.reconciler.Reconcile(ctx, proof, body, signature)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		http.Error(w, "Synthetic payment not found", 404)
	case errors.Is(err, ErrConflict), errors.Is(err, ErrOutcomeState):
		http.Error(w, "Reconciliation conflict", 409)
	case err != nil:
		http.Error(w, "Reconciliation unavailable", 503)
	default:
		h.payment.writeSigned(w, map[string]string{"mode": "SYNTHETIC", "requestId": proof.RequestID,
			"evidenceId": proof.EvidenceID, "state": proof.State}, 200)
	}
}

// Metrics signs the exact method/path/actor/time, binding a fresh operator identity to this endpoint.
func (h *ControlHandler) AuthorizeMetrics(w http.ResponseWriter, r *http.Request) bool {
	return AuthorizeMetrics(w, r, h.operators, h.payment.now())
}

func AuthorizeMetrics(w http.ResponseWriter, r *http.Request, operators map[string]*rsa.PublicKey, now time.Time) bool {
	actor, timestamp := r.Header.Get("X-SIM-Actor"), r.Header.Get("X-SIM-Requested-At")
	instant, err := time.Parse(time.RFC3339Nano, timestamp)
	message := []byte("GET\n/metrics\n" + actor + "\n" + timestamp)
	_, ok := verifiedSignature(operators[actor], message, r.Header.Get("X-SIM-Signature"))
	if r.Method != "GET" || r.URL.Path != "/metrics" || r.URL.RawQuery != "" || err != nil ||
		!syntheticID.MatchString(actor) || !validRequestTime(instant, now) || !ok {
		http.Error(w, "Metrics signature required", 401)
		return false
	}
	return true
}
