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
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestMockFailureHandling(t *testing.T) {
	if os.Getenv("LMPS_FAILURE_FIXTURE") != "1" {
		t.Skip("run through the failures scenario in tests/integration/migrations.py")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	admin := isolatedTestPool(t, ctx)
	store := NewStore(testRolePool(t, ctx, admin, "lmps_sandbox_writer"))
	memberKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	memberKeys := map[string]*rsa.PrivateKey{"SIM-BANK-A": memberKey, "SIM-BANK-B": otherKey}
	responseKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer := &testSigner{key: responseKey}
	var mode atomic.Int64
	var receipts atomic.Int64
	started := make(chan struct{}, 8)
	release := make(chan struct{})
	persistRelease := make(chan struct{})
	pauseRelease := make(chan struct{})
	core := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 8193))
		var p Payment
		digest := sha256.Sum256(body)
		signature, decodeErr := base64.StdEncoding.DecodeString(r.Header.Get("X-SIM-Signature"))
		if r.Method != "POST" || r.URL.Path != "/transfer" || err != nil || len(body) > 8192 ||
			json.Unmarshal(body, &p) != nil || memberKeys[p.Member] == nil || decodeErr != nil ||
			rsa.VerifyPSS(&memberKeys[p.Member].PublicKey, crypto.SHA256, digest[:], signature, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) != nil {
			w.WriteHeader(401)
			return
		}
		receipts.Add(1)
		switch mode.Load() {
		case 1:
			w.WriteHeader(503)
			return
		case 2:
			started <- struct{}{}
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		case 3:
			_, _ = w.Write([]byte(`{"status":"FAILED"}`))
			return
		case 4:
			started <- struct{}{}
			<-r.Context().Done()
			return
		case 5:
			started <- struct{}{}
			select {
			case <-persistRelease:
			case <-r.Context().Done():
				return
			}
		case 6:
			started <- struct{}{}
			select {
			case <-pauseRelease:
			case <-r.Context().Done():
				return
			}
		}
		_, _ = w.Write([]byte(`{"status":"SUCCESS"}`))
	}))
	defer core.Close()
	pin := sha256.Sum256(core.Certificate().Raw)
	client := core.Client()
	client.Timeout = 2 * time.Second
	handler, err := NewMockHandler(store, map[string]*rsa.PublicKey{"SIM-BANK-A": &memberKey.PublicKey, "SIM-BANK-B": &otherKey.PublicKey},
		map[string]int64{"SIM-ALLOW": 100, "SIM-BLOCK": 100}, signer, core.URL, hex.EncodeToString(pin[:]), client)
	if err != nil {
		t.Fatal(err)
	}
	// Configure the tiny fixture before serving; production admission policy is not supplied.
	handler.admission = make(chan struct{}, 2)
	base := time.Now()
	var clock atomic.Int64
	clock.Store(base.UnixNano())
	handler.circuitNow = func() time.Time { return time.Unix(0, clock.Load()) }
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	encodeMember := func(member, id, sender string, amount int64) ([]byte, []byte) {
		t.Helper()
		p := Payment{Member: member, Service: "SIM-TRANSFER", IdempotencyKey: id, Reference: id,
			Sender: sender, Receiver: "SIM-RECIPIENT", Amount: amount, Currency: "LAK", RequestedAt: time.Now().UTC()}
		body, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(body)
		signature, err := rsa.SignPSS(rand.Reader, memberKeys[member], crypto.SHA256, digest[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		if err != nil {
			t.Fatal(err)
		}
		return body, signature
	}
	encode := func(id, sender string, amount int64) ([]byte, []byte) {
		return encodeMember("SIM-BANK-A", id, sender, amount)
	}
	post := func(requestCtx context.Context, body, signature []byte) (Result, int, error) {
		request, err := http.NewRequestWithContext(requestCtx, "POST", server.URL+"/sandbox/transfers", bytes.NewReader(body))
		if err != nil {
			return Result{}, 0, err
		}
		request.Header.Set("X-SIM-Signature", base64.StdEncoding.EncodeToString(signature))
		response, err := server.Client().Do(request)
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
		sig, err := base64.StdEncoding.DecodeString(response.Header.Get("X-SIM-Signature"))
		if err != nil || rsa.VerifyPSS(&responseKey.PublicKey, crypto.SHA256, digest[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) != nil {
			return Result{}, response.StatusCode, errors.New("invalid signed fixture response")
		}
		var result Result
		err = json.Unmarshal(data, &result)
		return result, response.StatusCode, err
	}
	body, signature := encode("SIM-ADMISSION-RECOVER", "SIM-ALLOW", 100)
	t.Run("bounded admission rejects before reading or persisting", func(t *testing.T) {
		endpoint, err := url.Parse(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		var slow []*tls.Conn
		for i := 0; i < 2; i++ {
			connection, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", endpoint.Host,
				server.Client().Transport.(*http.Transport).TLSClientConfig.Clone())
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
			slow = append(slow, connection)
		}
		deadline := time.Now().Add(time.Second)
		for len(handler.admission) != 2 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if len(handler.admission) != 2 {
			t.Fatal("slow bodies did not reach the admission checkpoint")
		}
		if _, status, err := post(ctx, body, signature); err != nil || status != 503 {
			t.Fatal("overload was not rejected")
		}
		var activity int
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM sandbox.mock_requests`).Scan(&activity); err != nil || activity != 0 || receipts.Load() != 0 {
			t.Fatal("overload created a decision or reached the core")
		}
		for _, connection := range slow {
			response, err := http.ReadResponse(bufio.NewReader(connection), nil)
			if err != nil {
				t.Fatal(err)
			}
			response.Body.Close()
			if response.StatusCode != 408 {
				t.Fatal("admitted slow input did not expire")
			}
		}
	})
	if result, status, err := post(ctx, body, signature); err != nil || status != 200 || result.State != "SUCCESS" {
		t.Fatal("admission did not recover")
	}
	mode.Store(1)
	var uncertain [][2][]byte
	for i := 0; i < 3; i++ {
		b, s := encode(fmt.Sprintf("SIM-CORE-FAIL-%d", i), "SIM-ALLOW", 100)
		uncertain = append(uncertain, [2][]byte{b, s})
		result, status, err := post(ctx, b, s)
		if err != nil || status != 202 || result.State != "UNKNOWN" {
			t.Fatal("ambiguous core failure was not retained")
		}
	}
	if receipts.Load() != 4 {
		t.Fatal("failure receipt count changed")
	}
	waitBody, waitSignature := encode("SIM-CIRCUIT-WAIT", "SIM-ALLOW", 100)
	waiting, status, err := post(ctx, waitBody, waitSignature)
	if err != nil || status != 202 || waiting.State != "READY" || receipts.Load() != 4 {
		t.Fatal("open circuit claimed or dispatched")
	}
	if _, status, err := post(ctx, waitBody, waitSignature); err != nil || status != 202 || receipts.Load() != 4 {
		t.Fatal("open retry dispatched")
	}

	var blockedBody, blockedSignature []byte
	for i := 0; i < 3; i++ {
		b, s := encode(fmt.Sprintf("SIM-CIRCUIT-BLOCK-%d", i), "SIM-BLOCK", 1000)
		if i == 2 {
			signer.fail.Store(true)
			blockedBody, blockedSignature = b, s
		}
		_, status, err := post(ctx, b, s)
		if err != nil || (i < 2 && status != 202) || (i == 2 && status != 503) {
			t.Fatal("blocked/signing-outage fixture failed")
		}
	}
	signer.fail.Store(false)
	blocked, status, err := post(ctx, blockedBody, blockedSignature)
	if err != nil || status != 200 || blocked.State != "BLOCKED" || receipts.Load() != 4 {
		t.Fatal("circuit/signing failure changed a block")
	}

	clock.Store(base.Add(mockCircuitPause).UnixNano())
	mode.Store(2)
	type reply struct {
		result Result
		status int
		err    error
	}
	probeReply := make(chan reply, 1)
	go func() {
		result, status, err := post(ctx, waitBody, waitSignature)
		probeReply <- reply{result, status, err}
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("recovery probe did not reach core")
	}
	halfBody, halfSignature := encode("SIM-HALF-WAIT", "SIM-ALLOW", 100)
	half, status, err := post(ctx, halfBody, halfSignature)
	if err != nil || status != 202 || half.State != "READY" || receipts.Load() != 5 {
		t.Fatal("half-open circuit admitted a second probe")
	}
	close(release)
	probe := <-probeReply
	if probe.err != nil || probe.status != 200 || probe.result.State != "SUCCESS" || probe.result.RequestID != waiting.RequestID || probe.result.Attempts != waiting.Attempts {
		t.Fatal("successful recovery changed the original pending decision")
	}
	mode.Store(0)
	if result, status, err := post(ctx, halfBody, halfSignature); err != nil || status != 200 || result.State != "SUCCESS" || result.RequestID != half.RequestID {
		t.Fatal("closed circuit did not release pending intent")
	}
	for _, request := range uncertain {
		if result, status, err := post(ctx, request[0], request[1]); err != nil || status != 202 || result.State != "UNKNOWN" {
			t.Fatal("uncertain intent changed on recovery")
		}
	}
	if result, status, err := post(ctx, blockedBody, blockedSignature); err != nil || status != 200 || result.State != "BLOCKED" || receipts.Load() != 6 {
		t.Fatal("recovery resent unknown or blocked intent")
	}

	mode.Store(3)
	for i := 0; i < 3; i++ {
		b, s := encode(fmt.Sprintf("SIM-KNOWN-FAILED-%d", i), "SIM-ALLOW", 100)
		if result, status, err := post(ctx, b, s); err != nil || status != 200 || result.State != "FAILED" {
			t.Fatal("known financial decline was treated as outage")
		}
	}
	mode.Store(0)
	b, s := encode("SIM-AFTER-DECLINES", "SIM-ALLOW", 100)
	if result, status, err := post(ctx, b, s); err != nil || status != 200 || result.State != "SUCCESS" {
		t.Fatal("known declines tripped circuit")
	}

	mode.Store(4)
	for i := 0; i < 3; i++ {
		id := fmt.Sprintf("SIM-CALLER-CANCEL-%d", i)
		b, s := encode(id, "SIM-ALLOW", 100)
		requestCtx, abort := context.WithCancel(ctx)
		finished := make(chan error, 1)
		go func() { _, _, err := post(requestCtx, b, s); finished <- err }()
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			abort()
			t.Fatal("cancel fixture did not reach core")
		}
		abort()
		if err := <-finished; err == nil {
			t.Fatal("caller cancellation was not observed")
		}
		deadline := time.Now().Add(5 * time.Second)
		for {
			var state string
			if err := admin.QueryRow(ctx, `SELECT state FROM sandbox.mock_requests WHERE idempotency_key=$1`, id).Scan(&state); err != nil {
				t.Fatal(err)
			}
			if state == "UNKNOWN" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("canceled caller lost outcome uncertainty")
			}
			time.Sleep(time.Millisecond)
		}
	}
	mode.Store(0)
	b, s = encode("SIM-AFTER-CANCELS", "SIM-ALLOW", 100)
	if result, status, err := post(ctx, b, s); err != nil || status != 200 || result.State != "SUCCESS" {
		t.Fatal("caller cancellations tripped core circuit")
	}

	t.Run("unavailable writer login cannot dispatch", func(t *testing.T) {
		before := receipts.Load()
		login := store.Pool.Config().ConnConfig.User
		quoted := pgx.Identifier{login}.Sanitize()
		if _, err := admin.Exec(ctx, "ALTER ROLE "+quoted+" NOLOGIN"); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if _, err := admin.Exec(ctx, "ALTER ROLE "+quoted+" LOGIN"); err != nil {
				t.Error("cannot restore isolated writer login")
			}
			store.Pool.Reset()
		}()
		if _, err := admin.Exec(ctx, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename=$1`, login); err != nil {
			t.Fatal(err)
		}
		store.Pool.Reset()
		b, s := encode("SIM-LOGIN-OUTAGE", "SIM-ALLOW", 100)
		if _, status, err := post(ctx, b, s); err != nil || status != 503 || receipts.Load() != before {
			t.Fatal("unavailable login dispatched or claimed success")
		}
		var records int
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM sandbox.mock_requests WHERE idempotency_key='SIM-LOGIN-OUTAGE'`).Scan(&records); err != nil || records != 0 {
			t.Fatal("failed login left a decision")
		}
		if _, err := admin.Exec(ctx, "ALTER ROLE "+quoted+" LOGIN"); err != nil {
			t.Fatal(err)
		}
		store.Pool.Reset()
		if result, status, err := post(ctx, b, s); err != nil || status != 200 || result.State != "SUCCESS" || receipts.Load() != before+1 {
			t.Fatal("writer login recovery did not permit one dispatch")
		}
	})
	t.Run("blocked decision write expires before dispatch", func(t *testing.T) {
		before := receipts.Load()
		lock, err := admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer rollback(lock)
		if _, err := lock.Exec(ctx, `LOCK TABLE sandbox.mock_requests IN ACCESS EXCLUSIVE MODE`); err != nil {
			t.Fatal(err)
		}
		b, s := encode("SIM-DECISION-LOCK", "SIM-ALLOW", 100)
		if _, status, err := post(ctx, b, s); err != nil || status != 503 || receipts.Load() != before {
			t.Fatal("blocked decision did not fail without dispatch")
		}
		if err := lock.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		var records int
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM sandbox.mock_requests WHERE idempotency_key='SIM-DECISION-LOCK'`).Scan(&records); err != nil || records != 0 {
			t.Fatal("expired decision was partially committed")
		}
		if result, status, err := post(ctx, b, s); err != nil || status != 200 || result.State != "SUCCESS" || receipts.Load() != before+1 {
			t.Fatal("decision lock recovery did not permit one dispatch")
		}
	})
	t.Run("blocked outcome write requires reconciliation without resend", func(t *testing.T) {
		before := receipts.Load()
		mode.Store(5)
		b, s := encode("SIM-OUTCOME-LOCK", "SIM-ALLOW", 100)
		finished := make(chan reply, 1)
		go func() {
			result, status, err := post(ctx, b, s)
			finished <- reply{result, status, err}
		}()
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("outcome fixture did not reach core")
		}
		lock, err := admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer rollback(lock)
		if _, err := lock.Exec(ctx, `LOCK TABLE sandbox.mock_events IN ACCESS EXCLUSIVE MODE`); err != nil {
			t.Fatal(err)
		}
		close(persistRelease)
		response := <-finished
		if response.err != nil || response.status != 503 || receipts.Load() != before+1 {
			t.Fatal("unpersisted core result was reported as success")
		}
		if err := lock.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		pending, status, err := post(ctx, b, s)
		if err != nil || status != 202 || pending.State != "SENDING" || receipts.Load() != before+1 {
			t.Fatal("outcome persistence failure resent the intent")
		}
		var events, notices int
		if err := admin.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM sandbox.mock_events WHERE request_id=$1),
			(SELECT count(*) FROM sandbox.mock_outbox o JOIN sandbox.mock_events e USING(event_id) WHERE e.request_id=$1)`,
			pending.RequestID).Scan(&events, &notices); err != nil || events != 1 || notices != 1 {
			t.Fatal("failed outcome left partial event/outbox evidence")
		}
		// Only this test's authoritative core receipt justifies the later outcome.
		if err := store.Outcome(ctx, pending.RequestID, "SUCCESS", "SIM-RECONCILE"); err != nil {
			t.Fatal(err)
		}
		result, status, err := post(ctx, b, s)
		if err != nil || status != 200 || result.State != "SUCCESS" || result.RequestID != pending.RequestID ||
			result.Attempts != pending.Attempts || receipts.Load() != before+1 {
			t.Fatal("explicit reconciliation changed the decision or resent money")
		}
		mode.Store(0)
	})
	t.Run("member pause drains existing claims and resumes only ready intents", func(t *testing.T) {
		before := receipts.Load()
		mode.Store(6)
		b, s := encode("SIM-PAUSE-INFLIGHT", "SIM-ALLOW", 100)
		finished := make(chan reply, 1)
		go func() {
			result, status, err := post(ctx, b, s)
			finished <- reply{result, status, err}
		}()
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("pause fixture did not reach core")
		}
		if err := handler.SetMockDispatchPaused("SIM-BANK-A", true); err != nil {
			t.Fatal(err)
		}
		defer handler.SetMockDispatchPaused("SIM-BANK-A", false)
		if err := handler.SetMockDispatchPaused("SIM-NOT-REGISTERED", false); err == nil {
			t.Fatal("unregistered control scope accepted")
		}
		mode.Store(0)
		pendingBody, pendingSignature := encode("SIM-PAUSE-PENDING", "SIM-ALLOW", 100)
		pending, status, err := post(ctx, pendingBody, pendingSignature)
		if err != nil || status != 202 || pending.State != "READY" || receipts.Load() != before+1 {
			t.Fatal("paused member claimed or forwarded a new intent")
		}
		// Payment fields cannot become a control channel, even with a valid member signature.
		override := append(append([]byte(nil), pendingBody[:len(pendingBody)-1]...), []byte(`,"paused":false}`)...)
		digest := sha256.Sum256(override)
		overrideSignature, err := rsa.SignPSS(rand.Reader, memberKey, crypto.SHA256, digest[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		if err != nil {
			t.Fatal(err)
		}
		if _, status, err := post(ctx, override, overrideSignature); err != nil || status != 400 || receipts.Load() != before+1 {
			t.Fatal("request controlled the dispatch pause")
		}
		otherBody, otherSignature := encodeMember("SIM-BANK-B", "SIM-PAUSE-OTHER", "SIM-ALLOW", 100)
		if result, status, err := post(ctx, otherBody, otherSignature); err != nil || status != 200 || result.State != "SUCCESS" || receipts.Load() != before+2 {
			t.Fatal("member pause affected another member")
		}
		close(pauseRelease)
		drained := <-finished
		if drained.err != nil || drained.status != 200 || drained.result.State != "SUCCESS" || receipts.Load() != before+2 {
			t.Fatal("pause abandoned an existing dispatch")
		}
		if result, status, err := post(ctx, blockedBody, blockedSignature); err != nil || status != 200 || result.State != "BLOCKED" {
			t.Fatal("pause bypassed a block")
		}
		if result, status, err := post(ctx, uncertain[0][0], uncertain[0][1]); err != nil || status != 202 || result.State != "UNKNOWN" || receipts.Load() != before+2 {
			t.Fatal("pause changed an uncertain intent")
		}
		if err := handler.SetMockDispatchPaused("SIM-BANK-A", false); err != nil {
			t.Fatal(err)
		}
		result, status, err := post(ctx, pendingBody, pendingSignature)
		if err != nil || status != 200 || result.State != "SUCCESS" || result.RequestID != pending.RequestID ||
			result.Attempts != pending.Attempts || result.DecidedAt != pending.DecidedAt || receipts.Load() != before+3 {
			t.Fatal("resume changed the pending decision or failed to dispatch once")
		}
		if _, status, err := post(ctx, pendingBody, pendingSignature); err != nil || status != 200 || receipts.Load() != before+3 {
			t.Fatal("resume duplicated a dispatch")
		}
		if result, status, err := post(ctx, uncertain[0][0], uncertain[0][1]); err != nil || status != 202 || result.State != "UNKNOWN" || receipts.Load() != before+3 {
			t.Fatal("resume resent an uncertain intent")
		}
	})
	var metrics bytes.Buffer
	if err := store.WriteMetrics(ctx, &metrics); err != nil || !strings.Contains(metrics.String(), `stage="admission"`) ||
		!strings.Contains(metrics.String(), `stage="core_circuit"`) || strings.Contains(metrics.String(), "SIM-BANK") {
		t.Fatal("missing or unsafe failure metrics")
	}
	var decisions, requests, events, outbox int
	if err := admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM sandbox.mock_requests),
		(SELECT count(*) FROM sandbox.mock_events WHERE kind='DECISION'),
		(SELECT count(*) FROM sandbox.mock_events),(SELECT count(*) FROM sandbox.mock_outbox)`).Scan(&requests, &decisions, &events, &outbox); err != nil || requests != decisions || events != outbox {
		t.Fatal("failure handling broke atomic history")
	}
	t.Logf("bounded admission/circuit/recovery passed: %d decisions, %d matching events/outbox rows, %d verified core receipts", decisions, events, receipts.Load())
}
