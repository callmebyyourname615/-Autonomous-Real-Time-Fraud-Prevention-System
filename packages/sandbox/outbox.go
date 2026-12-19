package sandbox

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// RunOutbox shares pipeline metrics but authenticates publishing and receipts separately.
// Each pass is bounded; cancellation leaves unfinished claims for lease recovery.
func (s Store) RunOutbox(ctx context.Context, publisherPool, sinkPool *pgxpool.Pool, deliver func(context.Context, Notice) error) {
	publisher, sink := s, Store{Pool: sinkPool}
	publisher.Pool = publisherPool
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			for i := 0; i < 32 && ctx.Err() == nil; i++ {
				attempt, cancel := context.WithTimeout(ctx, 2*time.Second)
				result, err := publisher.PublishOne(attempt, func(delivery context.Context, notice Notice) error {
					if err := sink.ReceiveNotice(delivery, "SIM-CORE-NOTICES", notice); err != nil {
						return err
					}
					if notice.Alert != nil {
						if err := sink.ReceiveRiskAlert(delivery, *notice.Alert); err != nil {
							return err
						}
					}
					if deliver != nil {
						return deliver(delivery, notice)
					}
					return nil
				})
				cancel()
				if err != nil {
					if ctx.Err() == nil {
						slog.Warn("synthetic_outbox_unavailable")
					}
					break
				}
				if result.EventID == "" {
					break
				}
			}
		}
	}
}

// Notice has no payment payload, signature, account or dispatch capability.
type Notice struct {
	Alert       *RiskAlert `json:"alert,omitempty"`
	EventID     string     `json:"eventId"`
	RequestID   string     `json:"requestId"`
	Member      string     `json:"member"`
	Kind        string     `json:"kind"`
	State       string     `json:"state"`
	Action      string     `json:"action"`
	WouldAction string     `json:"wouldAction"`
	KnownAt     time.Time  `json:"knownAt"`
}

type Delivery struct {
	EventID     string
	Published   bool
	Quarantined bool
}

type claim struct {
	Notice
	owner    string
	attempts int
}

func (s Store) claimNotice(ctx context.Context) (claim, bool, error) {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return claim{}, false, err
	}
	defer rollback(tx)
	var candidate claim
	query := `SELECT e.event_id,e.request_id,e.kind,e.state,o.attempts,c.member,c.action,c.would_action,e.known_at
		FROM sandbox.mock_outbox o JOIN sandbox.mock_events e USING(event_id)
        JOIN sandbox.case_notice_context c USING(event_id)
		WHERE o.published_at IS NULL AND o.quarantined_at IS NULL AND o.next_attempt_at<=clock_timestamp()
		AND (o.lease_expires_at IS NULL OR o.lease_expires_at<=clock_timestamp())
		ORDER BY e.known_at,e.event_id FOR UPDATE OF o SKIP LOCKED LIMIT 1`
	var alertBody []byte
	columns := []any{
		&candidate.EventID, &candidate.RequestID, &candidate.Kind, &candidate.State, &candidate.attempts,
		&candidate.Member, &candidate.Action, &candidate.WouldAction, &candidate.KnownAt}
	if s.Score100Alerts {
		query = `SELECT e.event_id,e.request_id,e.kind,e.state,o.attempts,c.member,c.action,c.would_action,e.known_at,a.context
		 FROM sandbox.mock_outbox o JOIN sandbox.mock_events e USING(event_id)
		 JOIN sandbox.case_notice_context c USING(event_id)
		 LEFT JOIN sandbox.score100_alerts a USING(event_id)
		 WHERE o.published_at IS NULL AND o.quarantined_at IS NULL AND o.next_attempt_at<=clock_timestamp()
		 AND (o.lease_expires_at IS NULL OR o.lease_expires_at<=clock_timestamp())
		 ORDER BY e.known_at,e.event_id FOR UPDATE OF o SKIP LOCKED LIMIT 1`
		columns = append(columns, &alertBody)
	}
	err = tx.QueryRow(ctx, query).Scan(columns...)
	if errors.Is(err, pgx.ErrNoRows) {
		return claim{}, false, nil
	}
	if err != nil {
		return claim{}, false, err
	}
	if len(alertBody) != 0 {
		candidate.Alert = &RiskAlert{}
		if decodeControl(alertBody, candidate.Alert) != nil || candidate.Alert.validate() != nil ||
			candidate.Alert.EventID != candidate.EventID || candidate.Alert.RequestID != candidate.RequestID ||
			candidate.Alert.Member != candidate.Member || candidate.Kind != "DECISION" {
			return claim{}, false, errors.New("retained score100 alert unavailable")
		}
	}
	if candidate.attempts >= 5 {
		_, err = tx.Exec(ctx, `UPDATE sandbox.mock_outbox SET quarantined_at=clock_timestamp(),lease_owner=NULL,
			lease_expires_at=NULL,last_error_code='SIM_RETRY_LIMIT' WHERE event_id=$1`, candidate.EventID)
		if err != nil {
			return claim{}, false, err
		}
		return candidate, true, tx.Commit(ctx)
	}
	candidate.owner = rand.Text()
	candidate.attempts++
	_, err = tx.Exec(ctx, `UPDATE sandbox.mock_outbox SET attempts=attempts+1,lease_owner=$2,
		lease_expires_at=clock_timestamp()+interval '5 seconds' WHERE event_id=$1`, candidate.EventID, candidate.owner)
	if err != nil {
		return claim{}, false, err
	}
	return candidate, true, tx.Commit(ctx)
}

// PublishOne delivers only to the provided test sink. Delivery is at least once;
// consumers must persist a unique receipt. No database transaction spans the callback.
func (s Store) PublishOne(ctx context.Context, deliver func(context.Context, Notice) error) (Delivery, error) {
	if deliver == nil {
		return Delivery{}, errors.New("synthetic notification sink required")
	}
	candidate, found, err := s.claimNotice(ctx)
	if err != nil || !found {
		return Delivery{}, err
	}
	result := Delivery{EventID: candidate.EventID}
	if candidate.owner == "" {
		result.Quarantined = true
		return result, nil
	}
	start := time.Now()
	deliveryCtx, cancel := context.WithTimeout(ctx, time.Second)
	deliveryErr := deliver(deliveryCtx, candidate.Notice)
	if deliveryErr == nil {
		deliveryErr = deliveryCtx.Err()
	}
	cancel()
	s.observe("outbox_delivery", time.Since(start), deliveryErr != nil)
	var changed int64
	if deliveryErr == nil {
		update, err := s.Pool.Exec(ctx, `UPDATE sandbox.mock_outbox SET published_at=clock_timestamp(),
			lease_owner=NULL,lease_expires_at=NULL,last_error_code=NULL WHERE event_id=$1 AND lease_owner=$2`, candidate.EventID, candidate.owner)
		if err != nil {
			return result, err
		}
		changed, result.Published = update.RowsAffected(), true
	} else {
		// Error details can contain credentials or addresses; persist only a fixed code.
		delay := min(30, 1<<min(candidate.attempts-1, 5))
		update, err := s.Pool.Exec(ctx, `UPDATE sandbox.mock_outbox SET next_attempt_at=clock_timestamp()+$3::integer*interval '1 second',
			quarantined_at=CASE WHEN attempts>=5 THEN clock_timestamp() ELSE NULL END,
			lease_owner=NULL,lease_expires_at=NULL,last_error_code='SIM_DELIVERY_UNAVAILABLE'
			WHERE event_id=$1 AND lease_owner=$2`, candidate.EventID, candidate.owner, delay)
		if err != nil {
			return result, err
		}
		changed, result.Quarantined = update.RowsAffected(), candidate.attempts >= 5
	}
	if changed != 1 {
		return Delivery{}, errors.New("notification lease lost; leave delivery for deduplicated recovery")
	}
	return result, nil
}

// ReceiveNotice is the local synthetic sink: duplicate delivery creates one durable receipt.
func (s Store) ReceiveNotice(ctx context.Context, consumer string, notice Notice) error {
	if !syntheticID.MatchString(consumer) {
		return errors.New("synthetic consumer identity required")
	}
	command, err := s.Pool.Exec(ctx, `INSERT INTO sandbox.mock_notifications(consumer,event_id)
		SELECT $1,event_id FROM sandbox.mock_events WHERE event_id=$2 ON CONFLICT DO NOTHING`, consumer, notice.EventID)
	if err != nil {
		return err
	}
	if command.RowsAffected() == 0 {
		var exists bool
		if err := s.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sandbox.mock_notifications WHERE consumer=$1 AND event_id=$2)`, consumer, notice.EventID).Scan(&exists); err != nil || !exists {
			return errors.New("unknown synthetic notice")
		}
	}
	return nil
}

// RequeueNotice requires a synthetic review record and never changes a request state.
// An authenticated maker/approver API is deliberately not registered by any application.
func (s Store) RequeueNotice(ctx context.Context, eventID, reviewer, reason string) error {
	if !syntheticID.MatchString(reviewer) || len(reason) < 8 || len(reason) > 256 {
		return errors.New("synthetic reviewer and reason required")
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer rollback(tx)
	updated, err := tx.Exec(ctx, `UPDATE sandbox.mock_outbox SET attempts=0,next_attempt_at=clock_timestamp(),
		quarantined_at=NULL,lease_owner=NULL,lease_expires_at=NULL,last_error_code=NULL
		WHERE event_id=$1 AND published_at IS NULL AND quarantined_at IS NOT NULL`, eventID)
	if err != nil {
		return err
	}
	if updated.RowsAffected() != 1 {
		return errors.New("notice is not awaiting quarantined review")
	}
	if _, err := tx.Exec(ctx, `INSERT INTO sandbox.mock_notification_reviews(review_id,event_id,reviewer,reason) VALUES($1,$2,$3,$4)`, rand.Text(), eventID, reviewer, reason); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
