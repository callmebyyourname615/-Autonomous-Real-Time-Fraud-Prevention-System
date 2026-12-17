//go:build integration

package sandbox

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func testOutboxDeliveryIntegrity(t *testing.T, pool *pgxpool.Pool, store, sink Store) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var financialStates string
	if err := pool.QueryRow(ctx, `SELECT string_agg(request_id||':'||state,'|' ORDER BY request_id) FROM sandbox.mock_requests`).Scan(&financialStates); err != nil {
		t.Fatal(err)
	}
	var events int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM sandbox.mock_events`).Scan(&events); err != nil || events == 0 {
		t.Fatal("run the signed payment integrity test in the same disposable cluster first")
	}
	receive := func(ctx context.Context, notice Notice) error { return sink.ReceiveNotice(ctx, "SIM-OPS", notice) }
	var workers sync.WaitGroup
	failures := make(chan error, 2)
	for i := 0; i < 2; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for {
				result, err := store.PublishOne(ctx, receive)
				if err != nil {
					failures <- err
					return
				}
				if result.EventID == "" {
					return
				}
			}
		}()
	}
	workers.Wait()
	close(failures)
	for err := range failures {
		t.Fatal(err)
	}
	var notifications, published int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM sandbox.mock_notifications WHERE consumer='SIM-OPS'`).Scan(&notifications); err != nil || notifications != events {
		t.Fatalf("duplicate/missing notifications: %d expected %d", notifications, events)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM sandbox.mock_outbox WHERE published_at IS NOT NULL`).Scan(&published); err != nil || published != events {
		t.Fatal("outbox did not drain")
	}
	var eventID string
	if err := pool.QueryRow(ctx, `SELECT event_id FROM sandbox.mock_outbox ORDER BY event_id LIMIT 1`).Scan(&eventID); err != nil {
		t.Fatal(err)
	}
	reset := func() {
		t.Helper()
		if _, err := pool.Exec(ctx, `UPDATE sandbox.mock_outbox SET published_at=NULL,attempts=0,next_attempt_at=clock_timestamp(),lease_owner=NULL,lease_expires_at=NULL,quarantined_at=NULL WHERE event_id=$1`, eventID); err != nil {
			t.Fatal(err)
		}
	}
	reset()
	claimed, found, err := store.claimNotice(ctx)
	if err != nil || !found || claimed.EventID != eventID {
		t.Fatal("could not simulate a claimed notification")
	}
	if err := receive(ctx, claimed.Notice); err != nil {
		t.Fatal(err)
	}
	// The process stopped after delivery but before acknowledgment. Its durable lease blocks others.
	if result, err := store.PublishOne(ctx, receive); err != nil || result.EventID != "" {
		t.Fatal("active notification lease was stolen")
	}
	if _, err := pool.Exec(ctx, `UPDATE sandbox.mock_outbox SET lease_expires_at=clock_timestamp()-interval '1 second' WHERE event_id=$1`, eventID); err != nil {
		t.Fatal(err)
	}
	if result, err := store.PublishOne(ctx, receive); err != nil || !result.Published {
		t.Fatal("notification did not recover after the simulated crash")
	}
	reset()
	for attempt := 1; attempt <= 5; attempt++ {
		result, err := store.PublishOne(ctx, func(context.Context, Notice) error { return errors.New("PRIVATE-SENTINEL") })
		if err != nil || result.EventID != eventID || result.Published || result.Quarantined != (attempt == 5) {
			t.Fatalf("incorrect retry/quarantine at attempt %d: %v", attempt, err)
		}
		if attempt < 5 {
			var delayed bool
			if err := pool.QueryRow(ctx, `SELECT next_attempt_at>clock_timestamp() FROM sandbox.mock_outbox WHERE event_id=$1`, eventID).Scan(&delayed); err != nil || !delayed {
				t.Fatal("failed delivery has no backoff")
			}
			if _, err := pool.Exec(ctx, `UPDATE sandbox.mock_outbox SET next_attempt_at=clock_timestamp()-interval '1 second' WHERE event_id=$1`, eventID); err != nil {
				t.Fatal(err)
			}
		}
	}
	var errorCode string
	if err := pool.QueryRow(ctx, `SELECT last_error_code FROM sandbox.mock_outbox WHERE event_id=$1`, eventID).Scan(&errorCode); err != nil || strings.Contains(errorCode, "PRIVATE-SENTINEL") {
		t.Fatal("raw delivery error was stored")
	}
	if result, err := store.PublishOne(ctx, receive); err != nil || result.EventID != "" {
		t.Fatal("quarantined event was automatically replayed")
	}
	review := NewStore(pool) // Approval authentication is pending; only the fixture administrator reviews.
	if err := review.RequeueNotice(ctx, eventID, "", "no authority"); err == nil {
		t.Fatal("review identity was not required")
	}
	if err := store.RequeueNotice(ctx, eventID, "SIM-REVIEWER", "Synthetic sink recovery after repair"); err == nil {
		t.Fatal("publisher unexpectedly acquired review-record privileges")
	}
	if err := review.RequeueNotice(ctx, eventID, "SIM-REVIEWER", "Synthetic sink recovery after repair"); err != nil {
		t.Fatal(err)
	}
	if result, err := store.PublishOne(ctx, receive); err != nil || !result.Published {
		t.Fatal("reviewed notification replay failed")
	}
	var reviews int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM sandbox.mock_notification_reviews WHERE event_id=$1 AND reviewer='SIM-REVIEWER'`, eventID).Scan(&reviews); err != nil {
		t.Fatal(err)
	}
	if reviews != 1 {
		t.Fatal("notification replay lacks a durable review record")
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM sandbox.mock_notifications WHERE consumer='SIM-OPS'`).Scan(&notifications); err != nil || notifications != events {
		t.Fatal("recovery/replay duplicated a consumer effect")
	}
	var after string
	if err := pool.QueryRow(ctx, `SELECT string_agg(request_id||':'||state,'|' ORDER BY request_id) FROM sandbox.mock_requests`).Scan(&after); err != nil || after != financialStates {
		t.Fatal("notification replay modified financial request states")
	}
	t.Logf("two workers delivered %d unique notices; crash/retry/quarantine/reviewed replay preserved payment states", notifications)
}
