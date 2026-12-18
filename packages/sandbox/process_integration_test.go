//go:build integration

package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type crashChild struct {
	command *exec.Cmd
	output  *bufio.Scanner
	input   io.WriteCloser
}

func startCrashChild(t *testing.T, ctx context.Context, mode, id, coreURL, certificate string) *crashChild {
	t.Helper()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	childCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	command := exec.CommandContext(childCtx, binary, "-test.run=^TestProcessCrashHelper$", "-test.v")
	command.Env = append(os.Environ(), "LMPS_CRASH_MODE="+mode, "LMPS_CRASH_ID="+id,
		"LMPS_CRASH_CORE="+coreURL, "LMPS_CRASH_CERT="+certificate)
	output, err := command.StdoutPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	input, err := command.StdinPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	command.Stderr = os.Stderr
	if err := command.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		input.Close()
		if command.ProcessState == nil {
			_ = command.Process.Kill()
			_ = command.Wait()
		}
		cancel()
	})
	return &crashChild{command: command, output: bufio.NewScanner(output), input: input}
}

func (child *crashChild) checkpoint(t *testing.T, prefix string) string {
	t.Helper()
	for child.output.Scan() {
		if line := child.output.Text(); strings.HasPrefix(line, prefix) {
			return strings.TrimPrefix(line, prefix)
		}
	}
	t.Fatalf("child exited before %s", prefix)
	return ""
}

func waitCrashSQL(t *testing.T, ctx context.Context, admin *pgxpool.Pool, query, login string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var ready bool
		if err := admin.QueryRow(ctx, query, login).Scan(&ready); err != nil {
			t.Fatal(err)
		}
		if ready {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("child database checkpoint timed out")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestProcessCrashRecovery(t *testing.T) {
	if os.Getenv("LMPS_PROCESS_FIXTURE") != "1" {
		t.Skip("run through the process-recovery scenario in tests/integration/migrations.py")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	admin := isolatedTestPool(t, ctx)
	store := NewStore(testRolePool(t, ctx, admin, "lmps_sandbox_writer"))
	var mu sync.Mutex
	receipts := map[string][][]byte{}
	core := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/transfer" {
			http.NotFound(w, r)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 8193))
		var p Payment
		if err != nil || len(body) > 8192 || json.Unmarshal(body, &p) != nil || !strings.HasPrefix(p.Reference, "SIM-PROCESS-") {
			w.WriteHeader(400)
			return
		}
		mu.Lock()
		receipts[p.Reference] = append(receipts[p.Reference], append([]byte(nil), body...))
		mu.Unlock()
		w.WriteHeader(204)
	}))
	defer core.Close()
	certificate := base64.StdEncoding.EncodeToString(core.Certificate().Raw)
	for index, phase := range []string{"before_commit", "after_commit", "after_claim", "after_dispatch"} {
		t.Run(phase, func(t *testing.T) {
			id := fmt.Sprintf("SIM-PROCESS-%d", index)
			var unlock func()
			if phase == "before_commit" {
				lock, err := admin.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer rollback(lock)
				if _, err := lock.Exec(ctx, `LOCK TABLE sandbox.mock_outbox IN ACCESS EXCLUSIVE MODE`); err != nil {
					t.Fatal(err)
				}
				unlock = func() { rollback(lock) }
			}
			child := startCrashChild(t, ctx, phase, id, core.URL, certificate)
			login := child.checkpoint(t, "LMPS_READY ")
			if phase == "before_commit" {
				waitCrashSQL(t, ctx, admin, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity
					WHERE usename=$1 AND wait_event_type='Lock' AND query LIKE '%mock_outbox%')`, login)
			} else {
				child.checkpoint(t, "LMPS_CHECKPOINT ")
			}
			if err := child.command.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			if err := child.command.Wait(); err == nil {
				t.Fatal("expected a terminated process, not a successful return")
			}
			if unlock != nil {
				unlock()
			}
			waitCrashSQL(t, ctx, admin, `SELECT NOT EXISTS(SELECT 1 FROM pg_stat_activity WHERE usename=$1)`, login)
			var rows int
			if err := admin.QueryRow(ctx, `SELECT count(*) FROM sandbox.mock_requests WHERE idempotency_key=$1`, id).Scan(&rows); err != nil {
				t.Fatal(err)
			}
			if (phase == "before_commit" && rows != 0) || (phase != "before_commit" && rows != 1) {
				t.Fatal("crash left an unexpected effective decision")
			}
			immutable := func() string {
				t.Helper()
				var value string
				if err := admin.QueryRow(ctx, `SELECT jsonb_build_object('id',request_id,'decision',decision,
					'fingerprint',fingerprint,'observed_at',observed_at,'payload',encode(payload,'hex'),
					'signature',encode(signature,'hex'))::text FROM sandbox.mock_requests WHERE idempotency_key=$1`, id).Scan(&value); err != nil {
					t.Fatal(err)
				}
				return value
			}
			var original string
			if rows == 1 {
				original = immutable()
			}
			restarted := startCrashChild(t, ctx, "complete", id, core.URL, certificate)
			restarted.checkpoint(t, "LMPS_READY ")
			if err := restarted.command.Wait(); err != nil {
				t.Fatalf("restarted process failed: %v", err)
			}
			var requestID string
			if err := admin.QueryRow(ctx, `SELECT request_id FROM sandbox.mock_requests WHERE idempotency_key=$1`, id).Scan(&requestID); err != nil {
				t.Fatal(err)
			}
			record, err := store.Get(ctx, requestID)
			if err != nil {
				t.Fatal(err)
			}
			mu.Lock()
			got := append([][]byte(nil), receipts[id]...)
			mu.Unlock()
			wantReceipts, wantEvents := 1, 2
			if phase == "after_claim" || phase == "after_dispatch" {
				if record.State != "SENDING" {
					t.Fatal("uncertain dispatch was automatically resolved")
				}
				if phase == "after_claim" {
					wantReceipts = 0
				}
				if err := store.Outcome(ctx, requestID, "UNKNOWN", "SIM-PROCESS-RECOVERY"); err != nil {
					t.Fatal(err)
				}
				if phase == "after_dispatch" {
					if err := store.Outcome(ctx, requestID, "SUCCESS", "SIM-CORE-RECEIPT"); err != nil {
						t.Fatal(err)
					}
					wantEvents = 3
				}
			} else if record.State != "SUCCESS" {
				t.Fatal("safe restarted dispatch did not persist its result")
			}
			if len(got) != wantReceipts || (len(got) == 1 && !bytes.Equal(got[0], record.Payload)) {
				t.Fatal("process restart duplicated dispatch or changed original bytes")
			}
			final, err := store.Get(ctx, requestID)
			wantState := "SUCCESS"
			if phase == "after_claim" {
				wantState = "UNKNOWN"
			}
			if err != nil || final.State != wantState || (original != "" && immutable() != original) {
				t.Fatal("recovery changed immutable evidence or lost the reconciled state")
			}
			var decisions, events, outbox int
			if err := admin.QueryRow(ctx, `SELECT
				(SELECT count(*) FROM sandbox.mock_events WHERE request_id=$1 AND kind='DECISION'),
				(SELECT count(*) FROM sandbox.mock_events WHERE request_id=$1),
				(SELECT count(*) FROM sandbox.mock_outbox o JOIN sandbox.mock_events e USING(event_id) WHERE e.request_id=$1)`,
				requestID).Scan(&decisions, &events, &outbox); err != nil || decisions != 1 || events != wantEvents || outbox != events {
				t.Fatal("crash/recovery broke the atomic decision/event/outbox history")
			}
		})
	}
	t.Log("4 child processes were killed; 4 restarted processes retained one decision per intent and never resent uncertain dispatches")
}

func TestProcessCrashHelper(t *testing.T) {
	mode := os.Getenv("LMPS_CRASH_MODE")
	if mode == "" || os.Getenv("LMPS_PROCESS_FIXTURE") != "1" {
		t.Skip("child-process fixture only")
	}
	if mode != "before_commit" && mode != "after_commit" && mode != "after_claim" && mode != "after_dispatch" && mode != "complete" {
		t.Fatal("unknown crash phase")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	admin := isolatedTestPool(t, ctx)
	writer := testRolePool(t, ctx, admin, "lmps_sandbox_writer")
	store := NewStore(writer)
	var login string
	if err := writer.QueryRow(ctx, `SELECT current_user`).Scan(&login); err != nil {
		t.Fatal(err)
	}
	fmt.Println("LMPS_READY", login)
	pause := func() {
		fmt.Println("LMPS_CHECKPOINT", mode)
		if _, err := bufio.NewReader(os.Stdin).ReadString('\n'); err != nil {
			t.Fatal("parent checkpoint connection closed")
		}
	}
	id := os.Getenv("LMPS_CRASH_ID")
	p := Payment{Member: "SIM-BANK-A", Service: "SIM-TRANSFER", IdempotencyKey: id, Reference: id,
		Sender: id, Receiver: "SIM-RECIPIENT", Amount: 100, Currency: "LAK", RequestedAt: time.Now().UTC()}
	if !p.validate(time.Now()) || !strings.HasPrefix(id, "SIM-PROCESS-") {
		t.Fatal("synthetic process identity required")
	}
	body, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	// Storage/dispatch recovery fixture; member RSA authentication is tested separately.
	record, err := store.Decide(ctx, p, body, bytes.Repeat([]byte{'S'}, 128), 100)
	if err != nil {
		t.Fatal(err)
	}
	if mode == "after_commit" {
		pause()
	}
	claimed, err := store.Claim(ctx, record.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	if !claimed {
		return
	}
	if mode == "after_claim" {
		pause()
	}
	endpoint, err := url.Parse(os.Getenv("LMPS_CRASH_CORE"))
	if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() != "127.0.0.1" || endpoint.Path != "" {
		t.Fatal("only the pinned loopback mock core is accepted")
	}
	der, err := base64.StdEncoding.DecodeString(os.Getenv("LMPS_CRASH_CERT"))
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	client := &http.Client{Timeout: 2 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	request, err := http.NewRequestWithContext(ctx, "POST", endpoint.String()+"/transfer", bytes.NewReader(record.Payload))
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 204 {
		t.Fatal("mock core rejected dispatch")
	}
	if mode == "after_dispatch" {
		pause()
	}
	if err := store.Outcome(ctx, record.RequestID, "SUCCESS", "SIM-PROCESS-CORE"); err != nil {
		t.Fatal(err)
	}
}
