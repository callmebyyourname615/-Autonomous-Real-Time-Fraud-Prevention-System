package observations

import (
	"context"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type identifierGroup struct {
	Cohort     string         `json:"cohort"`
	FromMember string         `json:"fromMember"`
	ToMember   string         `json:"toMember"`
	Events     int            `json:"events"`
	Metrics    map[string]int `json:"metrics"`
}

func verifyInspectionScope(ctx context.Context, tx pgx.Tx, c *Configuration) error {
	var bound bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM fraud_ingest.configurations c
 JOIN fraud_ingest.principals p ON p.configuration=c.id AND p.login=c.consumer
 WHERE c.id=$1 AND c.consumer=$2 AND p.enabled AND c.expires_at>clock_timestamp())
 AND (SELECT sha256 FROM fraud_ingest.schema_migrations WHERE version=1)=$3
 AND (SELECT sha256 FROM fraud_core.schema_migrations WHERE version=15)=$4`,
		c.id, c.Consumer, schemaDigest(), producerDigest).Scan(&bound)
	if err != nil || !bound {
		return failure("OBSERVATION_INSPECTION_SCOPE_OR_SCHEMA_UNAVAILABLE")
	}
	return nil
}

// Inspection never claims, ACKs, retries, records a heartbeat or writes an assessment.
func inspectIdentifiers(ctx context.Context, pool *pgxpool.Pool, c *Configuration, mapping *SourceMapping, sourceReview bool) ([]identifierGroup, error) {
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, failure("OBSERVATION_INSPECTION_UNAVAILABLE")
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(ctx, "SET LOCAL statement_timeout='5s'; SET LOCAL lock_timeout='1s'"); err != nil {
		return nil, failure("OBSERVATION_INSPECTION_UNAVAILABLE")
	}
	if err = verifyInspectionScope(ctx, tx, c); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `WITH samples AS (
 (SELECT 'QUARANTINED'::text AS cohort,e.event_id,e.source_id,e.source_txtime,e.payload
  FROM fraud_core.transfer_outbox e
  WHERE e.observed_at>=transaction_timestamp()-interval '24 hours'
   AND e.quarantined_at IS NOT NULL AND e.processed_at IS NULL
   AND e.last_error_code='INVALID_SOURCE_OBSERVATION'
   AND (e.payload->>'frommember') COLLATE "C"=ANY($2::text[])
   AND (e.payload->>'tomember') COLLATE "C"=ANY($2::text[])
  ORDER BY e.event_id DESC LIMIT 100)
 UNION ALL
 (SELECT 'ACCEPTED',e.event_id,e.source_id,e.source_txtime,e.payload
  FROM (SELECT observed_at,event_id FROM fraud_ingest.observations
   WHERE configuration=$1 AND observed_at>=transaction_timestamp()-interval '24 hours'
   ORDER BY observed_at DESC,event_id DESC LIMIT 100) o
  JOIN fraud_core.transfer_outbox e ON e.event_id=o.event_id AND e.observed_at=o.observed_at
  WHERE e.processed_at IS NOT NULL
   AND (e.payload->>'frommember') COLLATE "C"=ANY($2::text[])
   AND (e.payload->>'tomember') COLLATE "C"=ANY($2::text[]))
 ) SELECT cohort,event_id,source_id,source_txtime,
 CASE WHEN octet_length(payload::text)<=65536 THEN payload ELSE '{}'::jsonb END
 FROM samples`, c.id, c.Members)
	if err != nil {
		return nil, failure("OBSERVATION_INSPECTION_QUERY_UNAVAILABLE")
	}
	defer rows.Close()
	groups := map[[3]string]*identifierGroup{}
	count := 0
	for rows.Next() {
		var cohort string
		var e claimed
		if rows.Scan(&cohort, &e.EventID, &e.SourceID, &e.TxTime, &e.Payload) != nil || count >= 200 {
			return nil, failure("OBSERVATION_INSPECTION_RESULT_INVALID")
		}
		count++
		var p Payload
		// Reject an unrecognized envelope without echoing source fields or partial values.
		if decodeClosed(e.Payload, &p, true) != nil || p.FromMember == nil || p.ToMember == nil {
			return nil, failure("OBSERVATION_INSPECTION_PAYLOAD_SHAPE_INVALID")
		}
		from := sort.SearchStrings(c.Members, *p.FromMember)
		to := sort.SearchStrings(c.Members, *p.ToMember)
		if from == len(c.Members) || c.Members[from] != *p.FromMember || to == len(c.Members) || c.Members[to] != *p.ToMember {
			return nil, failure("OBSERVATION_INSPECTION_SCOPE_MISMATCH")
		}
		key := [3]string{cohort, *p.FromMember, *p.ToMember}
		g := groups[key]
		if g == nil {
			g = &identifierGroup{cohort, key[1], key[2], 0, map[string]int{}}
			groups[key] = g
		}
		g.Events++
		a := AssessIdentifiers(p)
		g.Metrics["sender:"+a.SenderKind]++
		g.Metrics["receiver:"+a.ReceiverKind]++
		g.Metrics["qr:"+a.QRStructure]++
		for _, path := range a.ControlPaths {
			g.Metrics["control:"+path]++
		}
		if _, reason := decodePayloadReason(e.Payload, e.SourceID, e.TxTime, c.Mode == "SYNTHETIC", false); reason == "" {
			g.Metrics["legacyDecoder:ACCEPTED"]++
		} else {
			g.Metrics["legacyDecoder:REJECTED"]++
			g.Metrics["legacyDecoderRejectionReason:"+reason]++
		}
		if _, reason := decodePayloadReason(e.Payload, e.SourceID, e.TxTime, c.Mode == "SYNTHETIC", true); reason == "" {
			g.Metrics["currentDecoder:ACCEPTED"]++
			if sourceReview {
				projection, err := ProjectSource(p, mapping, time.Now().UTC())
				if err != nil {
					return nil, err
				}
				g.Metrics["proposedState:"+projection.ProposedState]++
				if projection.TxTimeUTC != nil {
					g.Metrics["projection:TIME_MAPPED"]++
				}
				if projection.AmountMinor != nil {
					g.Metrics["projection:EXACT_MINOR_UNITS"]++
				}
				for _, blocker := range projection.Blockers {
					g.Metrics["blocked:"+blocker]++
				}
			}
		} else {
			g.Metrics["currentDecoder:REJECTED"]++
			g.Metrics["currentDecoderRejectionReason:"+reason]++
		}
		if sourceReview {
			result := "OTHER"
			if p.Result == nil {
				result = "NULL"
			} else {
				switch *p.Result {
				case "":
					result = "EMPTY"
				case "OK", "ERROR", "PENDING", "4001", "4300", "4400", "4404", "4500", "4750", "4760", "4930", "4913", "4800", "4504", "4505", "4600", "7777", "8888":
					result = *p.Result
				}
			}
			revert := "OTHER"
			if p.ReversalCode == nil {
				revert = "NULL"
			} else if *p.ReversalCode == 0 {
				revert = "ZERO"
			} else if *p.ReversalCode == 1 {
				revert = "ONE"
			}
			response := "ABSENT"
			if p.ResponseTime != nil {
				response = "PRESENT"
			}
			g.Metrics["source:"+result+"/"+revert+"/"+response]++
		}
	}
	if rows.Err() != nil {
		return nil, failure("OBSERVATION_INSPECTION_QUERY_UNAVAILABLE")
	}
	result := make([]identifierGroup, 0, len(groups))
	for _, g := range groups {
		result = append(result, *g)
	}
	sort.Slice(result, func(i, j int) bool {
		a, b := result[i], result[j]
		if a.Cohort != b.Cohort {
			return a.Cohort < b.Cohort
		}
		if a.FromMember != b.FromMember {
			return a.FromMember < b.FromMember
		}
		return a.ToMember < b.ToMember
	})
	return result, nil
}
