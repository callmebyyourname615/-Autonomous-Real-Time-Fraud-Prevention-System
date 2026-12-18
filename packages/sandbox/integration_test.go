//go:build integration

package sandbox

import (
	"bufio"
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
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type testSigner struct {
	key  *rsa.PrivateKey
	fail atomic.Bool
}

func (s *testSigner) Public() crypto.PublicKey { return s.key.Public() }
func (s *testSigner) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if s.fail.Load() {
		return nil, errors.New("synthetic signer unavailable")
	}
	return s.key.Sign(random, digest, opts)
}

func isolatedTestPool(t *testing.T, ctx context.Context) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("LMPS_TEST_DATABASE_URL")
	endpoint, err := url.Parse(dsn)
	if err != nil || os.Getenv("LMPS_ISOLATED_TESTS") != "1" || endpoint.Hostname() != "127.0.0.1" ||
		endpoint.User.Username() != "lmps_test" || endpoint.Path != "/postgres" || os.Getenv("LMPS_TEST_CLUSTER_ID") == "" {
		t.Fatal("Run through tests/integration/migrations.py; an existing database is not accepted")
	}
	config, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid isolated test configuration")
	}
	config.MaxConns = 12
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal("cannot open isolated test cluster")
	}
	t.Cleanup(pool.Close)
	var cluster string
	if err := pool.QueryRow(ctx, `SELECT system_identifier::text FROM pg_control_system()`).Scan(&cluster); err != nil || cluster != os.Getenv("LMPS_TEST_CLUSTER_ID") {
		t.Fatal("refusing to use a different PostgreSQL cluster")
	}
	return pool
}

func TestMockPaymentIntegrity(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	pool := isolatedTestPool(t, ctx)
	writerPool := testRolePool(t, ctx, pool, "lmps_sandbox_writer")
	store := NewStore(writerPool)
	bankA, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	bankB, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	responseKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer := &testSigner{key: responseKey}
	keys := map[string]*rsa.PublicKey{"SIM-BANK-A": &bankA.PublicKey, "SIM-BANK-B": &bankB.PublicKey}
	var count atomic.Int64
	var bodiesMu sync.Mutex
	var bodies [][]byte
	lateDone := make(chan struct{})
	core := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/transfer" {
			http.NotFound(w, r)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(400)
			return
		}
		p, err := decodePayment(body)
		digest := sha256.Sum256(body)
		signature, _ := base64.StdEncoding.DecodeString(r.Header.Get("X-SIM-Signature"))
		if err != nil || keys[p.Member] == nil || rsa.VerifyPSS(keys[p.Member], crypto.SHA256, digest[:], signature,
			&rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) != nil {
			w.WriteHeader(401)
			return
		}
		count.Add(1)
		bodiesMu.Lock()
		bodies = append(bodies, append([]byte(nil), body...))
		bodiesMu.Unlock()
		if p.Receiver == "SIM-SLOW" {
			time.Sleep(1500 * time.Millisecond)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"SUCCESS"}`))
		if p.Receiver == "SIM-SLOW" {
			close(lateDone)
		}
	}))
	defer core.Close()
	corePin := sha256.Sum256(core.Certificate().Raw)
	coreClient := core.Client()
	coreClient.Timeout = time.Second
	profiles := map[string]int64{"SIM-ALLOW": 100, "SIM-BLOCK": 100, "SIM-TIMEOUT": 100, "SIM-CRASH": 100, "SIM-ROLLBACK": 100, "SIM-HOT": 100}
	nearMidnight := time.Date(2026, 12, 17, 23, 59, 30, 0, time.FixedZone("ICT", 7*3600))
	var clock atomic.Int64
	clock.Store(nearMidnight.UnixNano())
	var servers []*httptest.Server
	for i := 0; i < 2; i++ {
		handler, err := NewMockHandler(store, keys, profiles, signer, core.URL, hex.EncodeToString(corePin[:]), coreClient)
		if err != nil {
			t.Fatal(err)
		}
		handler.now = func() time.Time { return time.Unix(0, clock.Load()) }
		server := httptest.NewTLSServer(handler)
		defer server.Close()
		servers = append(servers, server)
	}
	encode := func(p Payment) ([]byte, []byte) {
		t.Helper()
		body, err := json.MarshalIndent(p, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		body = append(body, '\n')
		digest := sha256.Sum256(body)
		key := bankA
		if p.Member == "SIM-BANK-B" {
			key = bankB
		}
		signature, err := rsa.SignPSS(rand.Reader, key, crypto.SHA256, digest[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		if err != nil {
			t.Fatal(err)
		}
		return body, signature
	}
	post := func(index int, body, signature []byte) (Result, int, error) {
		request, err := http.NewRequestWithContext(ctx, "POST", servers[index].URL+"/sandbox/transfers", bytes.NewReader(body))
		if err != nil {
			return Result{}, 0, err
		}
		request.Header.Set("X-SIM-Signature", base64.StdEncoding.EncodeToString(signature))
		response, err := servers[index].Client().Do(request)
		if err != nil {
			return Result{}, 0, err
		}
		defer response.Body.Close()
		data, err := io.ReadAll(response.Body)
		if err != nil {
			return Result{}, response.StatusCode, err
		}
		if response.StatusCode != 200 && response.StatusCode != 202 {
			return Result{}, response.StatusCode, nil
		}
		digest := sha256.Sum256(data)
		sig, _ := base64.StdEncoding.DecodeString(response.Header.Get("X-SIM-Signature"))
		if rsa.VerifyPSS(&responseKey.PublicKey, crypto.SHA256, digest[:], sig,
			&rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) != nil {
			return Result{}, response.StatusCode, errors.New("invalid signed mock response")
		}
		var result Result
		err = json.Unmarshal(data, &result)
		return result, response.StatusCode, err
	}
	t.Run("slow and oversized bodies never update authenticated activity", func(t *testing.T) {
		endpoint, err := url.Parse(servers[0].URL)
		if err != nil {
			t.Fatal(err)
		}
		config := servers[0].Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		connection, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", endpoint.Host, config)
		if err != nil {
			t.Fatal(err)
		}
		defer connection.Close()
		if err := connection.SetDeadline(time.Now().Add(mockBodyTimeout + 3*time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(connection, "POST /sandbox/transfers HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n\r\n{"); err != nil {
			t.Fatal(err)
		}
		response, err := http.ReadResponse(bufio.NewReader(connection), nil)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != 408 {
			t.Fatal("slow body was not rejected by the handler deadline")
		}
		if _, status, err := post(0, bytes.Repeat([]byte{'X'}, 8193), nil); err != nil || status != 413 {
			t.Fatal("oversized body was not rejected")
		}
		var activity int
		if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM sandbox.mock_requests)+
			(SELECT count(*) FROM sandbox.mock_events)+(SELECT count(*) FROM sandbox.mock_outbox)`).Scan(&activity); err != nil || activity != 0 || count.Load() != 0 {
			t.Fatal("invalid body created authenticated activity or reached the core")
		}
	})
	// Each intent belongs to a member and service; references may repeat elsewhere.
	payment := Payment{Member: "SIM-BANK-A", Service: "SIM-TRANSFER", IdempotencyKey: "SIM-0001",
		Reference: "SIM-0001", Sender: "SIM-ALLOW", Receiver: "SIM-RECIPIENT", Amount: 100, Currency: "LAK", RequestedAt: nearMidnight}
	body, signature := encode(payment)
	t.Run("100 concurrent retries across two instances", func(t *testing.T) {
		var workers sync.WaitGroup
		failures := make(chan string, 100)
		ids := make(chan string, 100)
		for i := 0; i < 100; i++ {
			workers.Add(1)
			go func(index int) {
				defer workers.Done()
				result, status, err := post(index%2, body, signature)
				if err != nil || (status != 200 && status != 202) {
					failures <- fmt.Sprintf("request %d status %d: %v", index, status, err)
					return
				}
				ids <- result.RequestID
			}(i)
		}
		workers.Wait()
		close(failures)
		close(ids)
		for message := range failures {
			t.Error(message)
		}
		unique := map[string]bool{}
		for id := range ids {
			unique[id] = true
		}
		if len(unique) != 1 || count.Load() != 1 {
			t.Fatalf("decisions=%d core receipts=%d", len(unique), count.Load())
		}
		bodiesMu.Lock()
		defer bodiesMu.Unlock()
		if len(bodies) != 1 || !bytes.Equal(bodies[0], body) {
			t.Fatal("original signed bytes changed")
		}
	})
	first, status, err := post(0, body, signature)
	if err != nil || status != 200 || first.State != "SUCCESS" || first.Attempts != 1 {
		t.Fatalf("original result unavailable: status %d state %s", status, first.State)
	}
	t.Run("UTC persistence and business dates ignore session timezone", func(t *testing.T) {
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer rollback(tx)
		for _, zone := range []string{"UTC", "Asia/Vientiane", "Pacific/Honolulu"} {
			if _, err := tx.Exec(ctx, `SELECT set_config('TimeZone',$1,true)`, zone); err != nil {
				t.Fatal(err)
			}
			var stored time.Time
			var date, encodedTime, encodedDate string
			if err := tx.QueryRow(ctx, `SELECT observed_at,
				(observed_at AT TIME ZONE 'Asia/Vientiane')::date::text,
				decision->>'decidedAt',decision->>'decisionBusinessDate'
				FROM sandbox.mock_requests WHERE request_id=$1`, first.RequestID).
				Scan(&stored, &date, &encodedTime, &encodedDate); err != nil {
				t.Fatal(err)
			}
			if !stored.Equal(first.DecidedAt) || !strings.HasSuffix(encodedTime, "Z") ||
				date != first.DecisionBusinessDate || encodedDate != date || date != businessDate(stored) {
				t.Fatal("session timezone changed the stored instant or decision date")
			}
			for _, input := range []string{"2026-12-17T16:59:59.999999Z", "2026-12-17T17:00:00Z",
				"2026-12-18T00:00:00+07:00", "2026-12-31T17:00:00Z", "2028-02-28T17:00:00Z"} {
				instant, err := time.Parse(time.RFC3339Nano, input)
				if err != nil {
					t.Fatal(err)
				}
				if err := tx.QueryRow(ctx, `SELECT $1::timestamptz,($1::timestamptz AT TIME ZONE 'Asia/Vientiane')::date::text`, instant).
					Scan(&stored, &date); err != nil || !stored.Equal(instant) || date != businessDate(instant) {
					t.Fatalf("Go/PostgreSQL clock parity failed for %s in %s: %v", input, zone, err)
				}
			}
		}
	})
	t.Run("clock jumps expire signed requests without side effects", func(t *testing.T) {
		defer clock.Store(nearMidnight.UnixNano())
		var before, after [3]int
		counts := `SELECT (SELECT count(*) FROM sandbox.mock_requests),
			(SELECT count(*) FROM sandbox.mock_events),(SELECT count(*) FROM sandbox.mock_outbox)`
		if err := pool.QueryRow(ctx, counts).Scan(&before[0], &before[1], &before[2]); err != nil {
			t.Fatal(err)
		}
		receipts := count.Load()
		for _, shift := range []time.Duration{-requestClockSkew, requestClockSkew,
			-requestClockSkew - time.Nanosecond, requestClockSkew + time.Nanosecond} {
			clock.Store(nearMidnight.Add(shift).UnixNano())
			result, status, err := post(0, body, signature)
			want := 200
			if shift < -requestClockSkew || shift > requestClockSkew {
				want = 400
			}
			if err != nil || status != want {
				t.Fatalf("clock jump %s: status %d, want %d: %v", shift, status, want, err)
			}
			if status == 200 && (result.RequestID != first.RequestID || result.DecisionBusinessDate != first.DecisionBusinessDate ||
				!result.DecidedAt.Equal(first.DecidedAt) || result.Attempts != first.Attempts) {
				t.Fatal("clock jump changed the original decision")
			}
		}
		if err := pool.QueryRow(ctx, counts).Scan(&after[0], &after[1], &after[2]); err != nil || before != after || count.Load() != receipts {
			t.Fatal("clock jump created activity or another dispatch")
		}
	})
	t.Run("conflicts and signatures do not create another request", func(t *testing.T) {
		var beforeRows int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM sandbox.mock_requests`).Scan(&beforeRows); err != nil {
			t.Fatal(err)
		}
		changed := payment
		changed.Amount++
		b, s := encode(changed)
		if _, status, err := post(1, b, s); err != nil || status != 409 {
			t.Fatal("changed payment was not a conflict")
		}
		if _, status, err := post(1, body, []byte("invalid")); err != nil || status != 401 {
			t.Fatal("invalid signature was accepted")
		}
		if _, status, err := post(1, append([]byte(`{"amountLak":999,`), body[1:]...), signature); err != nil || status != 400 {
			t.Fatal("duplicate field was accepted")
		}
		if count.Load() != 1 {
			t.Fatal("invalid request reached core")
		}
		var afterRows int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM sandbox.mock_requests`).Scan(&afterRows); err != nil || beforeRows != afterRows {
			t.Fatal("invalid requests changed authenticated activity")
		}
		other := payment
		other.Member = "SIM-BANK-B"
		b, s = encode(other)
		result, status, err := post(1, b, s)
		if err != nil || status != 200 || result.RequestID == first.RequestID || result.Attempts != 1 {
			t.Fatal("member identities were conflated")
		}
	})
	t.Run("block persists despite signer outage and never dispatches", func(t *testing.T) {
		candidate := payment
		candidate.Sender, candidate.Amount = "SIM-BLOCK", 1000
		for i := 0; i < 2; i++ {
			candidate.IdempotencyKey = fmt.Sprintf("SIM-BLOCK-%d", i)
			b, s := encode(candidate)
			if _, status, err := post(0, b, s); err != nil || status != 200 {
				t.Fatal("mock baseline request failed")
			}
		}
		before := count.Load()
		candidate.IdempotencyKey = "SIM-BLOCK-FINAL"
		b, s := encode(candidate)
		signer.fail.Store(true)
		_, status, err := post(0, b, s)
		signer.fail.Store(false)
		if err != nil || status != 503 {
			t.Fatal("signer failure did not return unavailable")
		}
		result, status, err := post(1, b, s)
		if err != nil || status != 200 || result.Action != "BLOCK" || result.State != "BLOCKED" || count.Load() != before {
			t.Fatal("blocked request was forwarded or changed after a response failure")
		}
		if _, err := pool.Exec(ctx, `UPDATE sandbox.mock_requests SET state='SENDING' WHERE request_id=$1`, result.RequestID); err == nil {
			t.Fatal("database allowed dispatch state for a blocked request")
		}
	})
	t.Run("post-dispatch timeout stays unknown until authoritative reconciliation", func(t *testing.T) {
		candidate := payment
		candidate.IdempotencyKey, candidate.Sender, candidate.Receiver = "SIM-TIMEOUT", "SIM-TIMEOUT", "SIM-SLOW"
		b, s := encode(candidate)
		before := count.Load()
		result, status, err := post(0, b, s)
		if err != nil || status != 202 || result.State != "UNKNOWN" {
			t.Fatal("timeout falsely reported success")
		}
		for i := 0; i < 3; i++ {
			if _, status, err := post(i%2, b, s); err != nil || status != 202 {
				t.Fatal("unknown retry failed")
			}
		}
		if count.Load() != before+1 {
			t.Fatal("unknown request was speculatively resent")
		}
		select {
		case <-lateDone:
		case <-ctx.Done():
			t.Fatal("mock authoritative outcome did not arrive")
		}
		if err := store.Outcome(ctx, result.RequestID, "SUCCESS", "SIM-LATE-CORE"); err != nil {
			t.Fatal(err)
		}
		late, status, err := post(1, b, s)
		if err != nil || status != 200 || late.State != "SUCCESS" || late.RequestID != result.RequestID || count.Load() != before+1 {
			t.Fatal("late success did not reconcile without another dispatch")
		}
	})
	t.Run("restart after dispatch claim cannot resend", func(t *testing.T) {
		candidate := payment
		candidate.IdempotencyKey, candidate.Sender = "SIM-CRASH", "SIM-CRASH"
		b, s := encode(candidate)
		record, err := store.Decide(ctx, candidate, b, s, 100)
		if err != nil {
			t.Fatal(err)
		}
		claimed, err := store.Claim(ctx, record.RequestID)
		if err != nil || !claimed {
			t.Fatal("mock dispatch claim failed")
		}
		before := count.Load()
		result, status, err := post(1, b, s)
		if err != nil || status != 202 || result.State != "SENDING" || count.Load() != before {
			t.Fatal("a different instance resent a claimed request")
		}
		if err := store.Outcome(ctx, record.RequestID, "UNKNOWN", "SIM-RECOVERY"); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("failed outbox insert rolls back the decision", func(t *testing.T) {
		if _, err := pool.Exec(ctx, `CREATE FUNCTION sandbox.fail_outbox() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic outbox failure'; END $$`); err != nil {
			t.Fatal(err)
		}
		defer pool.Exec(ctx, `DROP FUNCTION sandbox.fail_outbox()`)
		if _, err := pool.Exec(ctx, `CREATE TRIGGER reject_mock_outbox BEFORE INSERT ON sandbox.mock_outbox FOR EACH ROW EXECUTE FUNCTION sandbox.fail_outbox()`); err != nil {
			t.Fatal(err)
		}
		defer pool.Exec(ctx, `DROP TRIGGER reject_mock_outbox ON sandbox.mock_outbox`)
		candidate := payment
		candidate.IdempotencyKey, candidate.Sender = "SIM-ROLLBACK", "SIM-ROLLBACK"
		b, s := encode(candidate)
		before := count.Load()
		if _, status, err := post(0, b, s); err != nil || status != 503 {
			t.Fatal("failed transaction was not rejected")
		}
		var rows int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM sandbox.mock_requests WHERE idempotency_key='SIM-ROLLBACK'`).Scan(&rows); err != nil || rows != 0 || count.Load() != before {
			t.Fatal("failed commit left a decision or dispatched a payment")
		}
	})
	t.Run("fresh signed retry across midnight reuses the original outcome", func(t *testing.T) {
		clock.Store(nearMidnight.Add(time.Minute).UnixNano())
		payment.RequestedAt = nearMidnight.Add(time.Minute)
		b, s := encode(payment)
		before := count.Load()
		result, status, err := post(1, b, s)
		if err != nil || status != 200 || result.RequestID != first.RequestID || result.Attempts != 1 || count.Load() != before ||
			!result.DecidedAt.Equal(first.DecidedAt) || result.DecisionBusinessDate != first.DecisionBusinessDate {
			t.Fatal("day boundary created a new decision or duplicate dispatch")
		}
	})
	t.Run("concurrent distinct intents have a deterministic account sequence", func(t *testing.T) {
		before := count.Load()
		var workers sync.WaitGroup
		results := make(chan Result, 20)
		failures := make(chan string, 20)
		for i := 0; i < 20; i++ {
			candidate := payment
			candidate.Sender = "SIM-HOT"
			candidate.IdempotencyKey, candidate.Reference = fmt.Sprintf("SIM-HOT-%d", i), fmt.Sprintf("SIM-HOT-%d", i)
			b, s := encode(candidate)
			workers.Add(1)
			go func(index int, body, signature []byte) {
				defer workers.Done()
				result, status, err := post(index%2, body, signature)
				if err != nil || status != 200 {
					failures <- fmt.Sprintf("status %d: %v", status, err)
					return
				}
				results <- result
			}(i, b, s)
		}
		workers.Wait()
		close(results)
		close(failures)
		for message := range failures {
			t.Error(message)
		}
		attempts := map[int]bool{}
		for result := range results {
			attempts[result.Attempts] = true
		}
		for i := 1; i <= 20; i++ {
			if !attempts[i] {
				t.Fatalf("missing deterministic attempt sequence %d", i)
			}
		}
		if count.Load() != before+20 {
			t.Fatal("distinct intents were lost or duplicated")
		}
	})
	var requests, decisions, events, outbox int
	for query, target := range map[string]*int{
		`SELECT count(*) FROM sandbox.mock_requests`:                     &requests,
		`SELECT count(*) FROM sandbox.mock_events WHERE kind='DECISION'`: &decisions,
		`SELECT count(*) FROM sandbox.mock_events`:                       &events,
		`SELECT count(*) FROM sandbox.mock_outbox`:                       &outbox,
	} {
		if err := pool.QueryRow(ctx, query).Scan(target); err != nil {
			t.Fatal(err)
		}
	}
	if requests != decisions || events != outbox {
		t.Fatalf("atomicity mismatch: requests=%d decisions=%d events=%d outbox=%d", requests, decisions, events, outbox)
	}
	var metrics bytes.Buffer
	if err := store.WriteMetrics(ctx, &metrics); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(metrics.String(), fmt.Sprintf("lmps_mock_outbox_pending %d", outbox)) ||
		!strings.Contains(metrics.String(), "lmps_mock_unknown_requests 1") ||
		strings.Contains(metrics.String(), "SIM-BANK") || strings.Contains(metrics.String(), first.RequestID) {
		t.Fatal("queue health or metric privacy failed")
	}
	for _, stage := range []string{"authentication", "decision_transaction", "dispatch_claim", "dispatch", "outcome_persistence", "response_signing"} {
		if store.metrics.stages[stage] == nil || store.metrics.stages[stage].count == 0 {
			t.Fatal("missing executed core stage", stage)
		}
	}
	if store.metrics.stages["response_signing"].errors == 0 || store.metrics.stages["dispatch"].errors == 0 ||
		store.metrics.stages["authentication"].errors == 0 || store.metrics.stages["decision_transaction"].errors == 0 {
		t.Fatal("expected core error counters missing")
	}
	t.Logf("verified %d requests, %d effective decisions, %d append-only events/outbox records", requests, decisions, events)
	t.Run("notification worker delivery and reviewed replay", func(t *testing.T) {
		publisher := NewStore(testRolePool(t, ctx, pool, "lmps_sandbox_publisher"))
		sink := NewStore(testRolePool(t, ctx, pool, "lmps_sandbox_sink"))
		testOutboxDeliveryIntegrity(t, pool, publisher, sink)
	})
	t.Run("database roles and member isolation", func(t *testing.T) {
		testDatabaseAccess(t, ctx, pool, writerPool)
	})
}
