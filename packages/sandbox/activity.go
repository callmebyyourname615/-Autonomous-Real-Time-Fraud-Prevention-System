package sandbox

import (
	"context"
	"github.com/jackc/pgx/v5"
	"time"
)

const RiskContextVersion = "synthetic-risk-context-v1"

type RecipientActivity struct {
	Status        string     `json:"status"`
	PriorAttempts int        `json:"priorAttempts"`
	LastSeenAt    *time.Time `json:"lastSeenAt"`
}
type UnresolvedActivity struct {
	Status    string `json:"status"`
	Reason    string `json:"reason"`
	ScanLimit int    `json:"scanLimit"`
	Ready     *int   `json:"ready"`
	Sending   *int   `json:"sending"`
	Unknown   *int   `json:"unknown"`
}
type RiskContextEvidence struct {
	SchemaVersion    string             `json:"schemaVersion"`
	AsOf             time.Time          `json:"asOf"`
	Basis            string             `json:"basis"`
	WindowStart      time.Time          `json:"windowStart"`
	WindowEnd        time.Time          `json:"windowEnd"`
	PriorAttempts24h int                `json:"priorAttempts24h"`
	Recipient        RecipientActivity  `json:"recipient"`
	Unresolved       UnresolvedActivity `json:"unresolved"`
}

func unresolvedActivity(ctx context.Context, tx pgx.Tx, p Payment) (UnresolvedActivity, error) {
	result := UnresolvedActivity{Status: "UNAVAILABLE", Reason: "STATE_LIMIT", ScanLimit: 10000}
	var count, ready, sending, unknown int
	err := tx.QueryRow(ctx, `WITH sample AS MATERIALIZED (
 SELECT state FROM sandbox.mock_requests WHERE member=$1 AND sender=$2 AND currency=$3
 AND state IN ('READY','SENDING','UNKNOWN') ORDER BY observed_at,request_id LIMIT 10001)
 SELECT count(*),count(*) FILTER(WHERE state='READY'),count(*) FILTER(WHERE state='SENDING'),count(*) FILTER(WHERE state='UNKNOWN') FROM sample`, p.Member, p.Sender, p.Currency).Scan(&count, &ready, &sending, &unknown)
	if err != nil {
		return result, err
	}
	if count <= 10000 {
		result.Status = "AVAILABLE"
		result.Reason = "COMPLETE_RETAINED_STATE"
		result.Ready = &ready
		result.Sending = &sending
		result.Unknown = &unknown
	}
	return result, nil
}
