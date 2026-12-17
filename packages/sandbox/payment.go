// Package sandbox proves payment integrity against local test cores only.
// No deployed application registers this prototype handler.
package sandbox

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"lmps-secure/packages/contracts"
	"lmps-secure/packages/detection"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var ErrConflict = errors.New("idempotency payload conflict")
var syntheticID = regexp.MustCompile(`^SIM-[A-Z0-9_-]{1,60}$`)

func decodePayment(body []byte) (Payment, error) {
	var payment Payment
	decoder := json.NewDecoder(bytes.NewReader(body))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return payment, errors.New("payment must be an object")
	}
	allowed := map[string]bool{"member": true, "service": true, "idempotencyKey": true,
		"reference": true, "sender": true, "receiver": true, "amountLak": true, "currency": true, "requestedAt": true}
	seen := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || !allowed[key] || seen[key] {
			return payment, errors.New("unknown or duplicate payment field")
		}
		seen[key] = true
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return payment, err
		}
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') || len(seen) != len(allowed) {
		return payment, errors.New("incomplete payment object")
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return payment, errors.New("trailing payment data")
	}
	err := json.Unmarshal(body, &payment)
	return payment, err
}

type Payment struct {
	Member         string    `json:"member"`
	Service        string    `json:"service"`
	IdempotencyKey string    `json:"idempotencyKey"`
	Reference      string    `json:"reference"`
	Sender         string    `json:"sender"`
	Receiver       string    `json:"receiver"`
	Amount         int64     `json:"amountLak"`
	Currency       string    `json:"currency"`
	RequestedAt    time.Time `json:"requestedAt"`
}

func (p Payment) validate(now time.Time) bool {
	for _, id := range []string{p.Member, p.IdempotencyKey, p.Reference, p.Sender, p.Receiver} {
		if !syntheticID.MatchString(id) {
			return false
		}
	}
	return p.Service == "SIM-TRANSFER" && p.Currency == "LAK" && p.Amount > 0 &&
		validRequestTime(p.RequestedAt, now)
}

func (p Payment) fingerprint() string {
	p.RequestedAt = time.Time{} // A freshly signed retry can have a new transport time.
	data, _ := json.Marshal(p)
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

type Result struct {
	RequestID            string    `json:"requestId"`
	Mode                 string    `json:"mode"`
	Action               string    `json:"action"`
	State                string    `json:"state"`
	Score                int       `json:"score"`
	Attempts             int       `json:"attempts5m"`
	PolicyVersion        string    `json:"policyVersion"`
	ModelVersion         string    `json:"modelVersion"`
	FeatureVersion       string    `json:"featureVersion"`
	DecidedAt            time.Time `json:"decidedAt"`
	DecisionBusinessDate string    `json:"decisionBusinessDate,omitempty"`
}

type Record struct {
	Result
	Fingerprint string
	Payload     []byte
	Signature   []byte
}

type Store struct {
	Pool    *pgxpool.Pool
	metrics *stageMetrics
}

func scan(row pgx.Row) (Record, error) {
	var record Record
	var data []byte
	var state string
	err := row.Scan(&data, &state, &record.Fingerprint, &record.Payload, &record.Signature)
	if err != nil {
		return record, err
	}
	if err := json.Unmarshal(data, &record.Result); err != nil {
		return record, err
	}
	record.State = state
	return record, nil
}

const recordColumns = `decision, state, fingerprint, payload, signature`

func (s Store) Get(ctx context.Context, id string) (Record, error) {
	return scan(s.Pool.QueryRow(ctx, `SELECT `+recordColumns+` FROM sandbox.mock_requests WHERE request_id=$1`, id))
}

func event(ctx context.Context, tx pgx.Tx, id, requestID, kind, state string) error {
	if _, err := tx.Exec(ctx, `INSERT INTO sandbox.mock_events(event_id,request_id,kind,state) VALUES($1,$2,$3,$4)`, id, requestID, kind, state); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO sandbox.mock_outbox(event_id) VALUES($1)`, id)
	return err
}

func rollback(tx pgx.Tx) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = tx.Rollback(ctx)
}

// Decide commits one effective decision and outbox event before any mock dispatch.
func (s Store) Decide(ctx context.Context, p Payment, body, signature []byte, median int64) (record Record, resultErr error) {
	start := time.Now()
	defer func() { s.observe("decision_transaction", time.Since(start), resultErr != nil) }()
	if median <= 0 || p.Amount <= 0 {
		return Record{}, errors.New("invalid synthetic scoring input")
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return Record{}, err
	}
	defer rollback(tx)
	scope, _ := json.Marshal([]string{"intent", p.Member, p.Service, p.IdempotencyKey})
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, string(scope)); err != nil {
		return Record{}, err
	}
	existing, err := scan(tx.QueryRow(ctx, `SELECT `+recordColumns+` FROM sandbox.mock_requests WHERE member=$1 AND service=$2 AND idempotency_key=$3`, p.Member, p.Service, p.IdempotencyKey))
	if err == nil {
		if existing.Fingerprint != p.fingerprint() {
			return Record{}, ErrConflict
		}
		return existing, tx.Commit(ctx)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return Record{}, err
	}
	account, _ := json.Marshal([]string{"account", p.Member, p.Sender, p.Currency})
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, string(account)); err != nil {
		return Record{}, err
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return Record{}, err
	}
	now = now.UTC()
	var attempts int
	// The account lock orders already-committed attempts even at the same clock tick.
	if err := tx.QueryRow(ctx, `SELECT count(*)+1 FROM sandbox.mock_requests WHERE member=$1 AND sender=$2 AND currency=$3 AND observed_at >= $4 AND observed_at <= $5`,
		p.Member, p.Sender, p.Currency, now.Add(-5*time.Minute), now).Scan(&attempts); err != nil {
		return Record{}, err
	}
	decision := detection.Assess(contracts.Observation{Transfer: contracts.Transfer{Amount: p.Amount}, Median: median, Attempts: attempts})
	state := "READY"
	if decision.Action == "BLOCK" {
		state = "BLOCKED"
	}
	result := Result{RequestID: "SIM-" + rand.Text(), Mode: "SYNTHETIC", Action: decision.Action,
		State: state, Score: decision.Score, Attempts: attempts, PolicyVersion: "synthetic-points-v1",
		ModelVersion: "synthetic-median-v1", FeatureVersion: "synthetic-5m-v1", DecidedAt: now,
		DecisionBusinessDate: businessDate(now)}
	data, err := json.Marshal(result)
	if err != nil {
		return Record{}, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO sandbox.mock_requests(request_id,member,service,idempotency_key,fingerprint,sender,currency,observed_at,payload,signature,action,state,decision)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`, result.RequestID, p.Member, p.Service, p.IdempotencyKey,
		p.fingerprint(), p.Sender, p.Currency, now, body, signature, result.Action, state, data)
	if err != nil {
		return Record{}, err
	}
	if err := event(ctx, tx, result.RequestID+":decision", result.RequestID, "DECISION", state); err != nil {
		return Record{}, err
	}
	return Record{Result: result, Fingerprint: p.fingerprint(), Payload: body, Signature: signature}, tx.Commit(ctx)
}

func (s Store) Claim(ctx context.Context, id string) (bool, error) {
	start := time.Now()
	result, err := s.Pool.Exec(ctx, `UPDATE sandbox.mock_requests SET state='SENDING' WHERE request_id=$1 AND state='READY'`, id)
	s.observe("dispatch_claim", time.Since(start), err != nil)
	return result.RowsAffected() == 1, err
}

// Outcome is called only by the mock connector/reconciliation test, never by a public API.
func (s Store) Outcome(ctx context.Context, id, state, source string) (resultErr error) {
	start := time.Now()
	defer func() { s.observe("outcome_persistence", time.Since(start), resultErr != nil) }()
	if (state != "SUCCESS" && state != "FAILED" && state != "UNKNOWN") || !syntheticID.MatchString(source) {
		return errors.New("invalid mock outcome")
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer rollback(tx)
	var previous string
	if err := tx.QueryRow(ctx, `SELECT state FROM sandbox.mock_requests WHERE request_id=$1 FOR UPDATE`, id).Scan(&previous); err != nil {
		return err
	}
	if previous == state {
		return nil
	}
	if previous != "SENDING" && previous != "UNKNOWN" {
		return errors.New("outcome cannot replace this financial state")
	}
	if err := event(ctx, tx, id+":"+source, id, "OUTCOME", state); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE sandbox.mock_requests SET state=$2 WHERE request_id=$1`, id, state); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

type MockHandler struct {
	store      Store
	keys       map[string]*rsa.PublicKey
	profiles   map[string]int64
	signer     crypto.Signer
	coreURL    string
	client     *http.Client
	now        func() time.Time
	admission  chan struct{}
	circuit    coreCircuit
	circuitNow func() time.Time
	dispatchMu sync.RWMutex
	paused     map[string]bool
}

const mockBodyTimeout = 2 * time.Second // Synthetic budget; actual member stage budgets remain pending.

// SetMockDispatchPaused is a test-process control, never an HTTP or production control API.
// shortcut: pauses reset per handler restart; fleet control awaits signed operator policy.
func (h *MockHandler) SetMockDispatchPaused(member string, paused bool) error {
	if !syntheticID.MatchString(member) || h.keys[member] == nil {
		return errors.New("registered synthetic member required")
	}
	h.dispatchMu.Lock()
	defer h.dispatchMu.Unlock()
	if paused {
		if h.paused == nil {
			h.paused = make(map[string]bool)
		}
		h.paused[member] = true
	} else {
		delete(h.paused, member)
	}
	return nil
}

func (h *MockHandler) claim(ctx context.Context, id, member string) (bool, error) {
	h.dispatchMu.RLock()
	defer h.dispatchMu.RUnlock()
	if h.paused[member] {
		return false, nil
	}
	// Pause acknowledgement excludes new claim attempts; previously claimed requests still drain.
	return h.store.Claim(ctx, id)
}

// NewMockHandler accepts only a pinned TLS core on loopback. The main gateway never calls it.
func NewMockHandler(store Store, keys map[string]*rsa.PublicKey, profiles map[string]int64,
	signer crypto.Signer, coreURL, corePin string, client *http.Client) (*MockHandler, error) {
	endpoint, err := url.Parse(coreURL)
	if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() != "127.0.0.1" || endpoint.Port() == "" ||
		(endpoint.Path != "" && endpoint.Path != "/") || endpoint.RawQuery != "" || endpoint.Fragment != "" || endpoint.User != nil {
		return nil, errors.New("mock core must be an HTTPS loopback test server")
	}
	if client == nil || signer == nil {
		return nil, errors.New("mock signing and TLS client are required")
	}
	if store.Pool == nil {
		return nil, errors.New("isolated mock database is required")
	}
	if store.metrics == nil {
		store = NewStore(store.Pool)
	}
	validKey := func(key *rsa.PublicKey) bool {
		return key != nil && key.N != nil && key.N.BitLen() >= 2048 && key.N.BitLen() <= 8192 && key.E >= 3 && key.E%2 == 1
	}
	responseKey, ok := signer.Public().(*rsa.PublicKey)
	if !ok || !validKey(responseKey) {
		return nil, errors.New("mock response signer requires an RSA key of at least 2048 bits")
	}
	memberKeys := make(map[string]*rsa.PublicKey, len(keys))
	for member, key := range keys {
		if !syntheticID.MatchString(member) || !validKey(key) {
			return nil, errors.New("invalid synthetic member verification key")
		}
		memberKeys[member] = &rsa.PublicKey{N: new(big.Int).Set(key.N), E: key.E}
	}
	baselines := make(map[string]int64, len(profiles))
	for sender, median := range profiles {
		if !syntheticID.MatchString(sender) || median <= 0 {
			return nil, errors.New("invalid synthetic account profile")
		}
		baselines[sender] = median
	}
	transport, ok := client.Transport.(*http.Transport)
	if !ok || transport.TLSClientConfig == nil || transport.TLSClientConfig.InsecureSkipVerify || len(corePin) != 64 {
		return nil, errors.New("mock core requires verified, pinned TLS")
	}
	transport = transport.Clone()
	transport.TLSClientConfig = transport.TLSClientConfig.Clone()
	transport.TLSClientConfig.MinVersion = tls.VersionTLS13
	verify := transport.TLSClientConfig.VerifyConnection
	transport.TLSClientConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 {
			return errors.New("mock core has no verified TLS identity")
		}
		if verify != nil {
			if err := verify(state); err != nil {
				return err
			}
		}
		digest := sha256.Sum256(state.PeerCertificates[0].Raw)
		if hex.EncodeToString(digest[:]) != corePin {
			return errors.New("mock core identity mismatch")
		}
		return nil
	}
	copy := *client
	copy.Transport = transport
	copy.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if copy.Timeout == 0 {
		copy.Timeout = 2 * time.Second
	}
	return &MockHandler{store: store, keys: memberKeys, profiles: baselines, signer: signer,
		coreURL: strings.TrimRight(coreURL, "/"), client: &copy, now: time.Now,
		admission: make(chan struct{}, mockAdmissionLimit), circuitNow: time.Now}, nil
}

func (h *MockHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Trace-ID", rand.Text())
	if r.Method != "POST" || r.URL.Path != "/sandbox/transfers" {
		http.NotFound(w, r)
		return
	}
	admissionStart := time.Now()
	controller := http.NewResponseController(w)
	if err := controller.SetReadDeadline(time.Now().Add(mockBodyTimeout)); err != nil {
		http.Error(w, "Mock request deadline unavailable", http.StatusServiceUnavailable)
		return
	}
	admission := h.admission
	select {
	case admission <- struct{}{}:
		defer func() { <-admission }()
		h.store.observe("admission", time.Since(admissionStart), false)
	default:
		// Expire unread input so HTTP/1 cleanup cannot turn rejection into a body wait.
		_ = controller.SetReadDeadline(time.Now())
		h.store.observe("admission", time.Since(admissionStart), true)
		http.Error(w, "Synthetic handler busy", http.StatusServiceUnavailable)
		return
	}
	authStart, authenticated := time.Now(), false
	defer func() {
		if !authenticated {
			h.store.observe("authentication", time.Since(authStart), true)
		}
	}()
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8192))
	if err != nil {
		var oversized *http.MaxBytesError
		var timeout net.Error
		switch {
		case errors.As(err, &oversized):
			http.Error(w, "Invalid synthetic request size", http.StatusRequestEntityTooLarge)
		case errors.As(err, &timeout) && timeout.Timeout():
			http.Error(w, "Synthetic request body timed out", http.StatusRequestTimeout)
		default:
			http.Error(w, "Invalid synthetic request body", http.StatusBadRequest)
		}
		return
	}
	if err := controller.SetReadDeadline(time.Time{}); err != nil {
		http.Error(w, "Mock request deadline unavailable", http.StatusServiceUnavailable)
		return
	}
	p, err := decodePayment(body)
	if err != nil || !p.validate(h.now()) {
		http.Error(w, "Invalid synthetic payment", 400)
		return
	}
	key := h.keys[p.Member]
	encodedSignature := r.Header.Get("X-SIM-Signature")
	if len(encodedSignature) > 1400 {
		http.Error(w, "Signature required", 401)
		return
	}
	signature, err := base64.StdEncoding.DecodeString(encodedSignature)
	digest := sha256.Sum256(body)
	if key == nil || err != nil || rsa.VerifyPSS(key, crypto.SHA256, digest[:], signature,
		&rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) != nil {
		http.Error(w, "Signature required", 401)
		return
	}
	authenticated = true
	h.store.observe("authentication", time.Since(authStart), false)
	median := h.profiles[p.Sender]
	if median <= 0 {
		http.Error(w, "Synthetic profile unavailable", 503)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	record, err := h.store.Decide(ctx, p, body, signature, median)
	if errors.Is(err, ErrConflict) {
		http.Error(w, "Idempotency conflict", 409)
		return
	}
	if err != nil {
		http.Error(w, "Mock decision unavailable", 503)
		return
	}
	if record.State == "READY" {
		circuitStart := time.Now()
		permit, allowed := h.circuit.allow(h.circuitNow())
		h.store.observe("core_circuit", time.Since(circuitStart), !allowed)
		if allowed {
			defer h.circuit.cancel(permit)
			claimed, err := h.claim(ctx, record.RequestID, p.Member)
			if err != nil {
				http.Error(w, "Mock dispatch unavailable", 503)
				return
			}
			if claimed {
				dispatchStart := time.Now()
				request, err := http.NewRequestWithContext(ctx, "POST", h.coreURL+"/transfer", bytes.NewReader(record.Payload))
				if err != nil {
					h.store.observe("dispatch", time.Since(dispatchStart), true)
					http.Error(w, "Mock dispatch unavailable", 503)
					return
				}
				request.Header.Set("Content-Type", "application/json")
				request.Header.Set("X-SIM-Signature", base64.StdEncoding.EncodeToString(record.Signature))
				state := "UNKNOWN"
				response, err := h.client.Do(request)
				if err == nil {
					data, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
					response.Body.Close()
					var result struct {
						Status string `json:"status"`
					}
					if readErr == nil && len(data) <= 4096 && response.StatusCode == 200 && json.Unmarshal(data, &result) == nil &&
						(result.Status == "SUCCESS" || result.Status == "FAILED") {
						state = result.Status
					}
				}
				h.store.observe("dispatch", time.Since(dispatchStart), state == "UNKNOWN")
				if ctx.Err() == nil {
					h.circuit.finish(permit, h.circuitNow(), state == "UNKNOWN")
				}
				// Persist uncertainty even if the member disconnected or its deadline expired.
				outcomeCtx, finish := context.WithTimeout(context.Background(), 2*time.Second)
				err = h.store.Outcome(outcomeCtx, record.RequestID, state, "SIM-CORE")
				finish()
				if err != nil {
					http.Error(w, "Mock outcome requires reconciliation", 503)
					return
				}
			}
		}
		record, err = h.store.Get(ctx, record.RequestID)
		if err != nil {
			http.Error(w, "Mock outcome unavailable", 503)
			return
		}
	}
	data, err := json.Marshal(record.Result)
	if err != nil {
		http.Error(w, "Mock response unavailable", 503)
		return
	}
	digest = sha256.Sum256(data)
	signStart := time.Now()
	responseSignature, err := h.signer.Sign(rand.Reader, digest[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256})
	h.store.observe("response_signing", time.Since(signStart), err != nil)
	if err != nil {
		http.Error(w, "Mock signer unavailable", 503)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-SIM-Signature", base64.StdEncoding.EncodeToString(responseSignature))
	if record.State == "UNKNOWN" || record.State == "SENDING" || record.State == "READY" {
		w.WriteHeader(http.StatusAccepted)
	}
	_, _ = w.Write(data)
}
