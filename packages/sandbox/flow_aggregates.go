package sandbox

import (
	"context"
	"errors"
	"lmps-secure/packages/contracts"
	"math/big"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

// The database returns three aggregates, never the individual financial rows.
func runtimeFlowWindows(ctx context.Context, tx pgx.Tx, p Payment, now time.Time) (FlowEvidence, error) {
	result := FlowEvidence{Status: "AVAILABLE", Reason: "LOCAL_SUCCESS_NOT_REVERSAL_ADJUSTED", SourceLimit: contracts.MaxActivityCount, Windows: []FlowWindow{}}
	rows, err := tx.Query(ctx, `WITH windows(minutes) AS (VALUES(5),(60),(1440)), flows AS NOT MATERIALIZED (
	 SELECT sender,receiver,amount,occurred_at,known_at FROM sandbox.successful_flows
	 WHERE member=$1 AND currency=$2 AND(sender=$3 OR receiver=$3)
	 AND occurred_at>=$4::timestamptz-interval '24 hours' AND occurred_at<=$4 AND known_at<=$4)
	 SELECT w.minutes,count(f.amount)::text,count(f.amount) FILTER(WHERE f.receiver=$3)::text,
	 count(f.amount) FILTER(WHERE f.sender=$3)::text,count(DISTINCT f.sender) FILTER(WHERE f.receiver=$3)::text,
	 COALESCE(sum(f.amount) FILTER(WHERE f.receiver=$3),0)::text,
	 COALESCE(sum(f.amount) FILTER(WHERE f.sender=$3),0)::text,max(f.known_at)
	 FROM windows w LEFT JOIN flows f ON f.occurred_at>=$4::timestamptz-w.minutes*interval '1 minute'
	 GROUP BY w.minutes ORDER BY w.minutes`, p.Member, p.Currency, p.Sender, now)
	if err != nil {
		return result, err
	}
	defer rows.Close()
	var previousIn, previousOut, previousSenders int64
	previousIncoming, previousOutgoing := new(big.Int), new(big.Int)
	limited := false
	n := 0
	for rows.Next() {
		var minutes int
		var source, in, out, senders, incomingText, outgoingText string
		var known *time.Time
		if err := rows.Scan(&minutes, &source, &in, &out, &senders, &incomingText, &outgoingText, &known); err != nil {
			return result, err
		}
		if n >= 3 || minutes != [3]int{5, 60, 1440}[n] {
			return result, errors.New("flow aggregation windows unavailable")
		}
		counts := [4]int64{}
		for i, text := range []string{source, in, out, senders} {
			value, err := strconv.ParseInt(text, 10, 64)
			if err != nil || value < 0 {
				return result, errors.New("flow aggregation counts unavailable")
			}
			counts[i] = value
		}
		if counts[1] > counts[0] || counts[2] > counts[0] || counts[3] > counts[1] || counts[0]-counts[1] > counts[2] ||
			(counts[0] > 0) != (known != nil) || (known != nil && known.After(now)) {
			return result, errors.New("flow aggregation source inconsistent")
		}
		incoming, validIn := new(big.Int).SetString(incomingText, 10)
		outgoing, validOut := new(big.Int).SetString(outgoingText, 10)
		if !validIn || !validOut || len(incomingText) > 50 || len(outgoingText) > 50 ||
			incoming.Sign() < 0 || outgoing.Sign() < 0 || incoming.String() != incomingText || outgoing.String() != outgoingText ||
			(incoming.Sign() > 0) != (counts[1] > 0) || (outgoing.Sign() > 0) != (counts[2] > 0) ||
			incoming.Cmp(previousIncoming) < 0 || outgoing.Cmp(previousOutgoing) < 0 ||
			counts[1] < previousIn || counts[2] < previousOut || counts[3] < previousSenders {
			return result, errors.New("flow aggregation values unavailable")
		}
		limited = limited || counts[0] > contracts.MaxActivityCount
		if !limited {
			projected := new(big.Int).Add(outgoing, big.NewInt(p.Amount))
			result.Windows = append(result.Windows, FlowWindow{Minutes: minutes, IncomingCount: int(counts[1]),
				OutgoingCount: int(counts[2]), IncomingSenders: int(counts[3]), IncomingLak: incomingText, OutgoingLak: outgoingText,
				ProjectedOutgoingLak: projected.String(), ProjectedTurnoverBps: ratioBps(projected, incoming)})
		}
		previousIn, previousOut, previousSenders = counts[1], counts[2], counts[3]
		previousIncoming, previousOutgoing = incoming, outgoing
		if known != nil {
			utc := known.UTC()
			known = &utc
		}
		result.LatestKnownAt = known
		n++
	}
	if err := rows.Err(); err != nil {
		return result, err
	}
	if n != 3 {
		return result, errors.New("flow aggregation incomplete")
	}
	if limited {
		result.Status, result.Reason = "UNAVAILABLE", "SOURCE_LIMIT"
		result.LatestKnownAt, result.Windows = nil, []FlowWindow{}
	}
	return result, nil
}
