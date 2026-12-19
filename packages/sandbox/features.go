package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"lmps-secure/packages/contracts"
	velocity "lmps-secure/packages/features"
	"time"

	"github.com/jackc/pgx/v5"
)

// runtimeActivity rebuilds from durable authenticated intents under the caller's account lock.
// shortcut: replay at most 10000 prior rows; use an approved aggregate store for higher-volume accounts.
func runtimeActivity(ctx context.Context, tx pgx.Tx, p Payment, now time.Time, enabled bool) (*contracts.VelocitySignals, int, *RiskContextEvidence, error) {
	rows, err := tx.Query(ctx, `SELECT observed_at,payload FROM sandbox.mock_requests
		WHERE member=$1 AND sender=$2 AND currency=$3 AND observed_at >= $4 AND observed_at <= $5
		ORDER BY observed_at,request_id LIMIT 10001`, p.Member, p.Sender, p.Currency, now.Add(-24*time.Hour), now)
	if err != nil {
		return nil, 0, nil, err
	}
	defer rows.Close()
	var window velocity.Window
	count := 0
	var activity *RiskContextEvidence
	if enabled {
		activity = &RiskContextEvidence{SchemaVersion: RiskContextVersion, AsOf: now, Basis: "AUTHENTICATED_RETAINED_LOCAL_ACTIVITY", WindowStart: now.Add(-24 * time.Hour), WindowEnd: now, Recipient: RecipientActivity{Status: "NOT_OBSERVED_IN_RETAINED_WINDOW"}}
	}
	for rows.Next() {
		count++
		if count > 10000 {
			return nil, 0, nil, errors.New("synthetic account history exceeds the runtime bound")
		}
		var observed time.Time
		var body []byte
		if err := rows.Scan(&observed, &body); err != nil {
			return nil, 0, nil, err
		}
		var prior Payment
		if json.Unmarshal(body, &prior) != nil || prior.Member != p.Member || prior.Sender != p.Sender ||
			prior.Currency != p.Currency || prior.Amount <= 0 || !syntheticID.MatchString(prior.Receiver) {
			return nil, 0, nil, errors.New("synthetic feature history is unavailable")
		}
		if enabled && prior.Receiver == p.Receiver {
			activity.Recipient.Status = "OBSERVED"
			activity.Recipient.PriorAttempts++
			seen := observed.UTC()
			activity.Recipient.LastSeenAt = &seen
		}
		if _, _, err := window.Add(contracts.Transfer{Time: observed, Receiver: prior.Receiver, Amount: prior.Amount}); err != nil {
			return nil, 0, nil, err
		}
	}
	if err := rows.Err(); err != nil {
		return nil, 0, nil, err
	}
	signals, attempts, err := window.Add(contracts.Transfer{Time: now, Receiver: p.Receiver, Amount: p.Amount})
	if err != nil {
		return nil, 0, nil, err
	}
	if !enabled {
		return signals, attempts, nil, nil
	}
	activity.PriorAttempts24h = count
	activity.Unresolved, err = unresolvedActivity(ctx, tx, p)
	if err != nil {
		return nil, 0, nil, err
	}
	return signals, attempts, activity, nil
}
