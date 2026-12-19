package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

var stageBounds = [...]float64{0.001, 0.005, 0.015, 0.025, 0.1, 1, 5}

type stageCount struct {
	count   uint64
	errors  uint64
	seconds float64
	buckets [len(stageBounds)]uint64
}

type stageMetrics struct {
	mu     sync.Mutex
	stages map[string]*stageCount
}

func NewStore(pool *pgxpool.Pool) Store {
	return Store{Pool: pool, metrics: &stageMetrics{stages: map[string]*stageCount{}}}
}

func (s Store) observe(stage string, duration time.Duration, failed bool) {
	if s.metrics == nil {
		return
	}
	switch stage {
	case "admission", "core_circuit", "authentication", "decision_transaction", "dispatch_claim", "dispatch", "outcome_persistence", "response_signing", "outbox_delivery":
	default:
		return // Never allow a request, member, account or error string to become a label.
	}
	s.metrics.mu.Lock()
	defer s.metrics.mu.Unlock()
	count := s.metrics.stages[stage]
	if count == nil {
		count = &stageCount{}
		s.metrics.stages[stage] = count
	}
	count.count++
	if failed {
		count.errors++
	}
	count.seconds += duration.Seconds()
	for i, bound := range stageBounds {
		if duration.Seconds() <= bound {
			count.buckets[i]++
		}
	}
}

// WriteMetrics exports synthetic pipeline samples and durable queue/UNKNOWN gauges.
func (s Store) WriteMetrics(ctx context.Context, w io.Writer) error {
	if s.Pool == nil || s.metrics == nil {
		return errors.New("mock metrics store is not configured")
	}
	var pending, unknown, quarantined int64
	var oldest float64
	if err := s.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM sandbox.mock_outbox WHERE published_at IS NULL),
		(SELECT count(*) FROM sandbox.mock_requests WHERE state='UNKNOWN'),
		(SELECT count(*) FROM sandbox.mock_outbox WHERE quarantined_at IS NOT NULL),
		COALESCE((SELECT greatest(extract(epoch FROM clock_timestamp()-min(e.known_at)),0)
		 FROM sandbox.mock_outbox o JOIN sandbox.mock_events e USING(event_id) WHERE o.published_at IS NULL),0)`,
	).Scan(&pending, &unknown, &quarantined, &oldest); err != nil {
		return err
	}
	fmt.Fprintln(w, "# TYPE lmps_mock_outbox_pending gauge")
	fmt.Fprintf(w, "lmps_mock_outbox_pending %d\n", pending)
	fmt.Fprintln(w, "# TYPE lmps_mock_unknown_requests gauge")
	fmt.Fprintf(w, "lmps_mock_unknown_requests %d\n", unknown)
	fmt.Fprintln(w, "# TYPE lmps_mock_outbox_quarantined gauge")
	fmt.Fprintf(w, "lmps_mock_outbox_quarantined %d\n", quarantined)
	fmt.Fprintln(w, "# TYPE lmps_mock_outbox_oldest_seconds gauge")
	fmt.Fprintf(w, "lmps_mock_outbox_oldest_seconds %g\n", oldest)
	s.writeStages(w)
	return nil
}

// WriteOutboxMetrics uses publisher-readable metadata; it cannot read financial requests.
func (s Store) WriteOutboxMetrics(ctx context.Context, w io.Writer) error {
	if s.Pool == nil || s.metrics == nil {
		return errors.New("mock outbox metrics store is not configured")
	}
	var pending, quarantined int64
	var oldest float64
	if err := s.Pool.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE o.quarantined_at IS NOT NULL),
 COALESCE(greatest(extract(epoch FROM clock_timestamp()-min(e.known_at)),0),0)
 FROM sandbox.mock_outbox o JOIN sandbox.mock_events e USING(event_id) WHERE o.published_at IS NULL`).Scan(&pending, &quarantined, &oldest); err != nil {
		return err
	}
	fmt.Fprintln(w, "# TYPE lmps_mock_outbox_pending gauge")
	fmt.Fprintf(w, "lmps_mock_outbox_pending %d\n", pending)
	fmt.Fprintln(w, "# TYPE lmps_mock_outbox_quarantined gauge")
	fmt.Fprintf(w, "lmps_mock_outbox_quarantined %d\n", quarantined)
	fmt.Fprintln(w, "# TYPE lmps_mock_outbox_oldest_seconds gauge")
	fmt.Fprintf(w, "lmps_mock_outbox_oldest_seconds %g\n", oldest)
	s.writeStages(w)
	return nil
}

func (s Store) writeStages(w io.Writer) {
	s.metrics.mu.Lock()
	defer s.metrics.mu.Unlock()
	fmt.Fprintln(w, "# TYPE lmps_mock_stage_duration_seconds histogram")
	fmt.Fprintln(w, "# TYPE lmps_mock_stage_errors_total counter")
	for stage, c := range s.metrics.stages {
		fmt.Fprintf(w, "lmps_mock_stage_errors_total{stage=%q} %d\n", stage, c.errors)
		for i, bound := range stageBounds {
			fmt.Fprintf(w, "lmps_mock_stage_duration_seconds_bucket{stage=%q,le=%q} %d\n", stage, fmt.Sprint(bound), c.buckets[i])
		}
		fmt.Fprintf(w, "lmps_mock_stage_duration_seconds_bucket{stage=%q,le=\"+Inf\"} %d\n", stage, c.count)
		fmt.Fprintf(w, "lmps_mock_stage_duration_seconds_count{stage=%q} %d\n", stage, c.count)
		fmt.Fprintf(w, "lmps_mock_stage_duration_seconds_sum{stage=%q} %g\n", stage, c.seconds)
	}
}
