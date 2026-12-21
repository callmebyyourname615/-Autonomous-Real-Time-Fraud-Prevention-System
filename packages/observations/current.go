package observations

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const CurrentSourceContract = "lmps-current-source-v1"

// CurrentSource is private core input; marshaling it must not expose source identifiers or payloads.
type CurrentSource struct {
	SourceID       int64            `json:"-"`
	SourceTxTime   time.Time        `json:"-"`
	HeadObservedAt time.Time        `json:"-"`
	Payload        Payload          `json:"-"`
	Projection     SourceProjection `json:"-"`
}

type CurrentSourceBatch struct {
	SnapshotAt     time.Time       `json:"snapshotAt"`
	ScopedEvents   int             `json:"scopedEvents"`
	SourceRecords  int             `json:"sourceRecords"`
	CurrentRecords int             `json:"currentRecords"`
	Statuses       map[string]int  `json:"statuses"`
	ProposedStates map[string]int  `json:"proposedStates"`
	Blockers       map[string]int  `json:"blockers"`
	Records        []CurrentSource `json:"-"`
}

// ReadCurrentSources reads a bounded, consistent sample for core preparation, never a delivery cursor.
// Only current-head content with a verified typed receipt is returned as private input.
func ReadCurrentSources(ctx context.Context, pool *pgxpool.Pool, c *Configuration, mapping *SourceMapping) (CurrentSourceBatch, error) {
	b := CurrentSourceBatch{Statuses: map[string]int{}, ProposedStates: map[string]int{}, Blockers: map[string]int{}}
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return CurrentSourceBatch{}, failure("CURRENT_SOURCE_READ_UNAVAILABLE")
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(ctx, "SET LOCAL statement_timeout='5s'; SET LOCAL lock_timeout='1s'"); err != nil {
		return CurrentSourceBatch{}, failure("CURRENT_SOURCE_READ_UNAVAILABLE")
	}
	if err = verifyInspectionScope(ctx, tx, c); err != nil {
		return CurrentSourceBatch{}, err
	}
	var typed bool
	if tx.QueryRow(ctx, `SELECT (SELECT sha256 FROM fraud_ingest.schema_migrations WHERE version=2)=$1
 AND NOT EXISTS(SELECT FROM fraud_ingest.schema_migrations WHERE version NOT IN (1,2))`, typedSchemaDigest()).Scan(&typed) != nil || !typed {
		return CurrentSourceBatch{}, failure("CURRENT_SOURCE_TYPED_SCHEMA_UNAVAILABLE")
	}
	if tx.QueryRow(ctx, "SELECT transaction_timestamp()").Scan(&b.SnapshotAt) != nil {
		return CurrentSourceBatch{}, failure("CURRENT_SOURCE_READ_UNAVAILABLE")
	}
	// shortcut: latest 1000 event IDs within one hour; use reviewed history ingestion for full coverage.
	// IDs bound sampling and break equal-content ties; source_heads, not ID order, selects current content.
	rows, err := tx.Query(ctx, `WITH latest AS MATERIALIZED (
 SELECT event_id,source_id,source_txtime,observed_at,payload,processed_at
 FROM fraud_core.transfer_outbox ORDER BY event_id DESC LIMIT 1000
), scoped AS MATERIALIZED (
 SELECT * FROM latest WHERE observed_at>=transaction_timestamp()-interval '1 hour'
 AND (payload->>'frommember') COLLATE "C"=ANY($2::text[])
 AND (payload->>'tomember') COLLATE "C"=ANY($2::text[])
), candidates AS (
 SELECT e.*,h.observed_at AS head_observed_at,
  h.fingerprint IS NOT NULL AS has_head,
  COALESCE(h.fingerprint=sha256(convert_to((e.payload-'operation')::text,'UTF8')),false) AS head_matches,
  o.event_id IS NOT NULL AND e.processed_at IS NOT NULL AS has_receipt,
  COALESCE(o.source_digest=sha256(convert_to(e.payload::text,'UTF8'))
   AND o.source_id=e.source_id AND o.source_txtime=e.source_txtime
   AND o.financial_state='UNKNOWN' AND o.mapping_version='UNMAPPED',false) AS receipt_verified,
  i.event_id IS NOT NULL AS has_identity,
  COALESCE(i.contract_version='lmps-source-identity-v2' AND i.mapping_status='UNMAPPED' AND NOT i.account_verified
   AND i.from_member=e.payload->>'frommember' AND i.to_member=e.payload->>'tomember'
   AND i.source_to_type IS NOT DISTINCT FROM e.payload->>'totype'
   AND i.source_qr_type IS NOT DISTINCT FROM e.payload->>'qrtype',false) AS identity_verified,
  i.sender_kind,i.receiver_kind,i.qr_structure,
  count(*) OVER(PARTITION BY e.source_id,e.source_txtime) AS events_for_source
 FROM scoped e
 LEFT JOIN fraud_core.source_heads h ON h.source_id=e.source_id AND h.source_txtime=e.source_txtime
 LEFT JOIN fraud_ingest.observations o ON o.observed_at=e.observed_at AND o.event_id=e.event_id AND o.configuration=$1
 LEFT JOIN fraud_ingest.identity_observations i ON i.observed_at=o.observed_at AND i.event_id=o.event_id
)
SELECT DISTINCT ON(source_id,source_txtime)
 source_id,source_txtime,head_observed_at,has_head,head_matches,has_receipt,receipt_verified,has_identity,identity_verified,
 sender_kind,receiver_kind,qr_structure,events_for_source,
 CASE WHEN octet_length(payload::text)<=65536 THEN payload ELSE '{}'::jsonb END
FROM candidates
ORDER BY source_id,source_txtime,head_matches DESC,has_receipt DESC,has_identity DESC,event_id DESC`, c.id, c.Members)
	if err != nil {
		return CurrentSourceBatch{}, failure("CURRENT_SOURCE_QUERY_UNAVAILABLE")
	}
	for rows.Next() {
		var v CurrentSource
		var headAt *time.Time
		var head, matches, receipt, verified, identity, identityVerified bool
		var sender, receiver, qr *string
		var events int
		var data []byte
		if b.SourceRecords >= 1000 || rows.Scan(&v.SourceID, &v.SourceTxTime, &headAt, &head, &matches, &receipt, &verified,
			&identity, &identityVerified, &sender, &receiver, &qr, &events, &data) != nil {
			rows.Close()
			return CurrentSourceBatch{}, failure("CURRENT_SOURCE_RESULT_INVALID")
		}
		b.SourceRecords++
		b.ScopedEvents += events
		state := "CURRENT_TYPED"
		switch {
		case !head:
			state = "HEAD_UNAVAILABLE"
		case !matches:
			state = "CURRENT_CONTENT_OUTSIDE_SAMPLE"
		case !receipt:
			state = "CURRENT_RECEIPT_UNAVAILABLE"
		case !identity:
			state = "LEGACY_RECEIPT_REVIEW_REQUIRED"
		default:
			p, decodeErr := DecodeTyped(data, v.SourceID, v.SourceTxTime, c.Mode == "SYNTHETIC")
			a := AssessIdentifiers(p)
			if !verified || !identityVerified || headAt == nil || decodeErr != nil || sender == nil || receiver == nil || qr == nil ||
				*sender != a.SenderKind || *receiver != a.ReceiverKind || *qr != a.QRStructure {
				rows.Close()
				return CurrentSourceBatch{}, failure("CURRENT_SOURCE_RECEIPT_CONTRACT_MISMATCH")
			}
			v.Payload, v.HeadObservedAt = p, *headAt
			v.Projection, err = ProjectSource(p, mapping, time.Now().UTC())
			if err != nil {
				rows.Close()
				return CurrentSourceBatch{}, err
			}
			b.CurrentRecords++
			b.Records = append(b.Records, v)
			b.ProposedStates[v.Projection.ProposedState]++
			for _, blocker := range v.Projection.Blockers {
				b.Blockers[blocker]++
			}
		}
		b.Statuses[state]++
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return CurrentSourceBatch{}, failure("CURRENT_SOURCE_QUERY_UNAVAILABLE")
	}
	if err = verifyInspectionScope(ctx, tx, c); err != nil {
		return CurrentSourceBatch{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return CurrentSourceBatch{}, failure("CURRENT_SOURCE_READ_UNAVAILABLE")
	}
	return b, nil
}
