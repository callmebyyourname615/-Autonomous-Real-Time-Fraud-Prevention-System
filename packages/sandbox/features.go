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

// runtimeFeatures rebuilds from durable authenticated intents under the caller's account lock.
// shortcut: replay at most 10000 prior rows; use an approved aggregate store for higher-volume accounts.
func runtimeFeatures(ctx context.Context, tx pgx.Tx, p Payment, now time.Time) (*contracts.VelocitySignals, int, error) {
	rows, err := tx.Query(ctx, `SELECT observed_at,payload FROM sandbox.mock_requests
		WHERE member=$1 AND sender=$2 AND currency=$3 AND observed_at >= $4 AND observed_at <= $5
		ORDER BY observed_at,request_id LIMIT 10001`, p.Member, p.Sender, p.Currency, now.Add(-24*time.Hour), now)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var window velocity.Window
	count := 0
	for rows.Next() {
		count++
		if count > 10000 {
			return nil, 0, errors.New("synthetic account history exceeds the runtime bound")
		}
		var observed time.Time
		var body []byte
		if err := rows.Scan(&observed, &body); err != nil {
			return nil, 0, err
		}
		var prior Payment
		if json.Unmarshal(body, &prior) != nil || prior.Member != p.Member || prior.Sender != p.Sender ||
			prior.Currency != p.Currency || prior.Amount <= 0 || !syntheticID.MatchString(prior.Receiver) {
			return nil, 0, errors.New("synthetic feature history is unavailable")
		}
		if _, _, err := window.Add(contracts.Transfer{Time: observed, Receiver: prior.Receiver, Amount: prior.Amount}); err != nil {
			return nil, 0, err
		}
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return window.Add(contracts.Transfer{Time: now, Receiver: p.Receiver, Amount: p.Amount})
}
