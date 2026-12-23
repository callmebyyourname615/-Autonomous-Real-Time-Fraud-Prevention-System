package sandbox

import (
	"context"
	"errors"
	"lmps-secure/packages/contracts"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

// Complete seconds use transactional aggregates; only the two fractional boundary seconds read attempts.
func runtimeCounterActivity(ctx context.Context, tx pgx.Tx, p Payment, now time.Time, risk bool) (*contracts.VelocitySignals, int, *RiskContextEvidence, error) {
	rows, err := tx.Query(ctx, `WITH windows(ordinal,cutoff) AS (VALUES
	 (0,$4::timestamptz-interval '1 minute'),(1,$4::timestamptz-interval '5 minutes'),
	 (2,$4::timestamptz-interval '10 minutes'),(3,$4::timestamptz-interval '1 hour'),(4,$4::timestamptz-interval '24 hours')),
	 ranges AS (SELECT *,date_trunc('second',cutoff)+CASE WHEN cutoff=date_trunc('second',cutoff)
	 THEN interval '0 seconds' ELSE interval '1 second' END AS lower_full,date_trunc('second',$4::timestamptz) AS upper_full FROM windows)
	 SELECT ordinal,COALESCE(sum(b.n),0)::text,
	 CASE WHEN ordinal=1 THEN COALESCE(sum(b.amount),0)::text ELSE '0' END,
	 count(DISTINCT b.receiver) FILTER(WHERE ordinal=1),COALESCE(bool_or(b.receiver=$5) FILTER(WHERE ordinal=1),false),
	 COALESCE(sum(b.n) FILTER(WHERE ordinal=4 AND b.receiver=$5),0)::text,
	 max(b.last_seen) FILTER(WHERE ordinal=4 AND b.receiver=$5)
	 FROM ranges r LEFT JOIN LATERAL (
	 SELECT attempts AS n,amount,receiver,last_seen FROM sandbox.activity_seconds
	 WHERE member=$1 AND sender=$2 AND currency=$3 AND bucket>=r.lower_full AND bucket<r.upper_full
	 UNION ALL SELECT 1,amount::numeric,receiver,observed_at FROM sandbox.account_attempts
	 WHERE member=$1 AND sender=$2 AND currency=$3 AND observed_at>=r.cutoff AND observed_at<r.lower_full
	 UNION ALL SELECT 1,amount::numeric,receiver,observed_at FROM sandbox.account_attempts
	 WHERE member=$1 AND sender=$2 AND currency=$3 AND observed_at>=r.upper_full AND observed_at<=$4
	 ) b ON true GROUP BY ordinal ORDER BY ordinal`, p.Member, p.Sender, p.Currency, now, p.Receiver)
	if err != nil {
		return nil, 0, nil, err
	}
	defer rows.Close()
	var counts [5]int
	var total int64
	var distinct, priorRecipient int
	var lastSeen *time.Time
	n := 0
	for rows.Next() {
		var ordinal int
		var countText, amountText, recipientText string
		var unique int
		var present bool
		var seen *time.Time
		if err := rows.Scan(&ordinal, &countText, &amountText, &unique, &present, &recipientText, &seen); err != nil {
			return nil, 0, nil, err
		}
		count, countErr := strconv.ParseInt(countText, 10, 64)
		if ordinal != n || n >= len(counts) || countErr != nil || count < 0 || count >= contracts.MaxActivityCount {
			return nil, 0, nil, errors.New("durable activity count unavailable or over limit")
		}
		counts[n] = int(count) + 1
		if n == 1 {
			amount, err := strconv.ParseInt(amountText, 10, 64)
			if err != nil || amount < 0 || p.Amount <= 0 || amount > (1<<63-1)-p.Amount || unique < 0 || int64(unique) > count {
				return nil, 0, nil, errors.New("durable attempted-value window unavailable or overflow")
			}
			total, distinct = amount+p.Amount, unique
			if !present {
				distinct++
			}
		}
		if n == 4 {
			recipient, err := strconv.ParseInt(recipientText, 10, 64)
			if err != nil || recipient < 0 || recipient > count || (recipient > 0) != (seen != nil) || (seen != nil && seen.After(now)) {
				return nil, 0, nil, errors.New("durable recipient window unavailable")
			}
			if seen != nil {
				utc := seen.UTC()
				seen = &utc
			}
			priorRecipient, lastSeen = int(recipient), seen
		}
		n++
	}
	if err := rows.Err(); err != nil {
		return nil, 0, nil, err
	}
	if n != 5 || counts[0] > counts[1] || counts[1] > counts[2] || counts[2] > counts[3] || counts[3] > counts[4] {
		return nil, 0, nil, errors.New("durable activity projection incomplete")
	}
	signals := &contracts.VelocitySignals{Version: "synthetic-velocity-v1", Attempts1m: counts[0], Attempts10m: counts[2],
		Attempts1h: counts[3], Attempts24h: counts[4], DistinctRecipients5m: distinct, AttemptAmount5m: strconv.FormatInt(total, 10)}
	if !risk {
		return signals, counts[1], nil, nil
	}
	activity := &RiskContextEvidence{SchemaVersion: RiskContextVersion, AsOf: now, Basis: "AUTHENTICATED_RETAINED_LOCAL_ACTIVITY",
		WindowStart: now.Add(-24 * time.Hour), WindowEnd: now, PriorAttempts24h: counts[4] - 1,
		Recipient: RecipientActivity{Status: "NOT_OBSERVED_IN_RETAINED_WINDOW", PriorAttempts: priorRecipient, LastSeenAt: lastSeen}}
	if priorRecipient > 0 {
		activity.Recipient.Status = "OBSERVED"
	}
	activity.Unresolved, err = unresolvedActivity(ctx, tx, p)
	return signals, counts[1], activity, err
}
