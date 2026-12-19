package sandbox

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

type DispatchOperator struct {
	Key             *rsa.PublicKey
	Store           Store
	statusAdmission chan struct{}
}

type DispatchCommand struct {
	Actor            string    `json:"actor"`
	OperationID      string    `json:"operationId"`
	Member           string    `json:"member"`
	Service          string    `json:"service"`
	Command          string    `json:"command"`
	ExpectedRevision *int64    `json:"expectedRevision"`
	Reason           string    `json:"reason"`
	RequestedAt      time.Time `json:"requestedAt"`
}

type DispatchStatusQuery struct {
	Actor           string    `json:"actor"`
	Member          string    `json:"member"`
	Service         string    `json:"service"`
	AfterRevision   *int64    `json:"afterRevision"`
	ThroughRevision *int64    `json:"throughRevision,omitempty"`
	RequestedAt     time.Time `json:"requestedAt"`
}

var ErrDispatchInvalid = errors.New("invalid synthetic dispatch command")
var ErrDispatchAccess = errors.New("synthetic dispatch authority denied")

// AddDispatchOperator is startup configuration; database scope is never supplied by a request.
func (h *ControlHandler) AddDispatchOperator(actor string, operator DispatchOperator) error {
	if !syntheticID.MatchString(actor) || !validRSAKey(operator.Key) || operator.Key.N.BitLen() > 8192 || operator.Store.Pool == nil ||
		h.operators[actor] != nil || h.authorities[actor].Key != nil || h.payment.keys[actor] != nil ||
		h.dispatchOperators[actor].Key != nil {
		return errors.New("dispatch requires a separate synthetic operator and database identity")
	}
	keys := []*rsa.PublicKey{h.payment.signer.Public().(*rsa.PublicKey)}
	for _, key := range h.payment.keys {
		keys = append(keys, key)
	}
	for _, authority := range h.authorities {
		keys = append(keys, authority.Key)
	}
	for _, key := range h.operators {
		keys = append(keys, key)
	}
	for _, existing := range h.dispatchOperators {
		keys = append(keys, existing.Key)
	}
	for _, key := range keys {
		if operator.Key.Equal(key) {
			return errors.New("dispatch cannot reuse another signing identity")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var raw []byte
	if operator.Store.Pool.QueryRow(ctx, `SELECT dispatch_control.actor()`).Scan(&raw) != nil {
		return errors.New("dispatch requires an available matching scoped database principal")
	}
	var principal struct {
		Actor   string   `json:"actor"`
		Members []string `json:"members"`
	}
	if json.Unmarshal(raw, &principal) != nil || principal.Actor != actor || len(principal.Members) == 0 {
		return errors.New("dispatch requires an available matching scoped database principal")
	}
	for _, member := range principal.Members {
		if h.payment.keys[member] == nil {
			return errors.New("dispatch scope requires a registered member")
		}
	}
	if h.dispatchOperators == nil {
		h.dispatchOperators = map[string]DispatchOperator{}
	}
	operator.statusAdmission = make(chan struct{}, 1)
	h.dispatchOperators[actor] = operator
	return nil
}

func (q DispatchCommand) valid(now time.Time) bool {
	return syntheticID.MatchString(q.Actor) && syntheticID.MatchString(q.OperationID) &&
		syntheticID.MatchString(q.Member) && syntheticID.MatchString(q.Reason) && q.Service == "SIM-TRANSFER" &&
		(q.Command == "PAUSE" || q.Command == "RESUME") && q.ExpectedRevision != nil && *q.ExpectedRevision >= 0 &&
		validRequestTime(q.RequestedAt, now)
}

func (s Store) DispatchChange(ctx context.Context, q DispatchCommand, body, signature []byte) (json.RawMessage, error) {
	if !q.valid(time.Now()) || len(body) == 0 || len(body) > 8192 || len(signature) < 256 || len(signature) > 1024 {
		return nil, ErrDispatchInvalid
	}
	identity := q
	identity.RequestedAt = time.Time{}
	canonical, err := json.Marshal(identity)
	if err != nil {
		return nil, ErrDispatchInvalid
	}
	fingerprint := sha256.Sum256(canonical)
	return s.dispatchResult(ctx, q.Actor, `SELECT dispatch_control.change($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
		q.Actor, q.OperationID, q.Member, q.Service, q.Command, q.ExpectedRevision, q.Reason,
		hex.EncodeToString(fingerprint[:]), q.RequestedAt, body, signature)
}

func (q DispatchStatusQuery) valid(now time.Time) bool {
	return syntheticID.MatchString(q.Actor) && syntheticID.MatchString(q.Member) && q.Service == "SIM-TRANSFER" &&
		q.AfterRevision != nil && *q.AfterRevision >= 0 &&
		(q.ThroughRevision == nil || *q.ThroughRevision >= *q.AfterRevision) && validRequestTime(q.RequestedAt, now)
}

func (s Store) DispatchStatus(ctx context.Context, q DispatchStatusQuery) (json.RawMessage, error) {
	if !q.valid(time.Now()) {
		return nil, ErrDispatchInvalid
	}
	return s.dispatchResult(ctx, q.Actor, `SELECT dispatch_control.status($1,$2,$3,$4,$5,$6)`,
		q.Actor, q.Member, q.Service, q.AfterRevision, q.ThroughRevision, q.RequestedAt)
}

func (s Store) dispatchResult(ctx context.Context, actor, query string, arguments ...any) (json.RawMessage, error) {
	if s.Pool == nil {
		return nil, errors.New("dispatch storage unavailable")
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer rollback(tx)
	if _, err := tx.Exec(ctx, `SELECT set_config('statement_timeout','1500',true),set_config('lock_timeout','1000',true)`); err != nil {
		return nil, err
	}
	var result []byte
	if err := tx.QueryRow(ctx, query, arguments...).Scan(&result); err != nil {
		return nil, err
	}
	var subject string
	if err := tx.QueryRow(ctx, `SELECT dispatch_control.actor()->>'actor'`).Scan(&subject); err != nil {
		return nil, err
	}
	if subject != actor {
		return nil, ErrDispatchAccess
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return json.RawMessage(result), nil
}

func dispatchFailure(w http.ResponseWriter, err error) {
	status, code := http.StatusServiceUnavailable, "DISPATCH_UNAVAILABLE"
	var database *pgconn.PgError
	if errors.As(err, &database) {
		switch database.Code {
		case "42501":
			status, code = http.StatusForbidden, "DISPATCH_ACCESS_DENIED"
		case "P4009":
			status, code = http.StatusConflict, "DISPATCH_CONFLICT"
		case "22023", "22003":
			status, code = http.StatusBadRequest, "DISPATCH_INVALID"
		}
	} else if errors.Is(err, ErrDispatchInvalid) {
		status, code = http.StatusBadRequest, "DISPATCH_INVALID"
	} else if errors.Is(err, ErrDispatchAccess) {
		status, code = http.StatusForbidden, "DISPATCH_ACCESS_DENIED"
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"code": code})
}

func (h *ControlHandler) dispatchCommand(w http.ResponseWriter, r *http.Request, ctx context.Context, body []byte) {
	var q DispatchCommand
	if decodeControl(body, &q) != nil || !q.valid(h.payment.now()) {
		dispatchFailure(w, ErrDispatchInvalid)
		return
	}
	operator, signature, verified := h.authorizeDispatch(w, r, q.Actor, q.Member, body)
	if !verified {
		return
	}
	result, err := operator.Store.DispatchChange(ctx, q, body, signature)
	if err != nil {
		dispatchFailure(w, err)
		return
	}
	h.writeDispatchResponse(w, result, body)
}

func (h *ControlHandler) authorizeDispatch(w http.ResponseWriter, r *http.Request, actor, member string, body []byte) (DispatchOperator, []byte, bool) {
	operator := h.dispatchOperators[actor]
	signature, verified := verifiedSignature(operator.Key, body, r.Header.Get("X-SIM-Signature"))
	if !verified {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"code": "DISPATCH_SIGNATURE_REQUIRED"})
		return operator, nil, false
	}
	if h.payment.keys[member] == nil {
		dispatchFailure(w, ErrDispatchAccess)
		return operator, nil, false
	}
	return operator, signature, true
}

func (h *ControlHandler) dispatchStatus(w http.ResponseWriter, r *http.Request, ctx context.Context, body []byte) {
	var q DispatchStatusQuery
	if decodeControl(body, &q) != nil || !q.valid(h.payment.now()) {
		dispatchFailure(w, ErrDispatchInvalid)
		return
	}
	operator, _, verified := h.authorizeDispatch(w, r, q.Actor, q.Member, body)
	if !verified {
		return
	}
	select {
	case operator.statusAdmission <- struct{}{}:
		defer func() { <-operator.statusAdmission }()
	default:
		dispatchFailure(w, errors.New("dispatch status busy"))
		return
	}
	result, err := operator.Store.DispatchStatus(ctx, q)
	if err != nil {
		dispatchFailure(w, err)
		return
	}
	h.writeDispatchResponse(w, result, body)
}

func (h *ControlHandler) writeDispatchResponse(w http.ResponseWriter, result json.RawMessage, body []byte) {
	var response map[string]json.RawMessage
	if json.Unmarshal(result, &response) != nil || response == nil {
		dispatchFailure(w, errors.New("invalid dispatch response"))
		return
	}
	digest := sha256.Sum256(body)
	response["requestSha256"], _ = json.Marshal(hex.EncodeToString(digest[:]))
	h.payment.writeSigned(w, response, http.StatusOK)
}
