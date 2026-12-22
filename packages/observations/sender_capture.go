package observations

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const SenderCaptureContract = "lmps-sender-input-capture-v1"
const SenderCaptureRequestContract = "lmps-sender-input-request-v1"

type SenderCaptureRequest struct {
	SchemaVersion string    `json:"schemaVersion"`
	SenderMember  string    `json:"senderMember"`
	ObservedFrom  time.Time `json:"observedFrom"`
	ObservedTo    time.Time `json:"observedTo"`
	EventFrom     time.Time `json:"eventFrom"`
	EventTo       time.Time `json:"eventTo"`
	MaxRevisions  int       `json:"maxRevisions"`
	MaxTargets    int       `json:"maxTargets"`
}

type SenderCaptureEvidence struct {
	Contract                 string               `json:"contract"`
	Configuration            string               `json:"configuration"`
	Mode                     string               `json:"mode"`
	SnapshotAt               time.Time            `json:"snapshotAt"`
	DatabaseInstance         time.Time            `json:"databaseInstance"`
	DatabaseSnapshot         string               `json:"databaseSnapshot"`
	Request                  SenderCaptureRequest `json:"request"`
	ProducerSHA256           string               `json:"producerSha256"`
	IntakeSHA256             string               `json:"intakeSha256"`
	TypedSHA256              string               `json:"typedSha256"`
	ScopeIndexSHA256         string               `json:"scopeIndexSha256"`
	PrefixIndexSHA256        string               `json:"prefixIndexSha256"`
	SourceKeyIndexSHA256     string               `json:"sourceKeyIndexSha256"`
	RecordsSHA256            string               `json:"recordsSha256"`
	GlobalScanned            int                  `json:"globalScanned"`
	GlobalPrefixCapped       bool                 `json:"globalPrefixCapped"`
	ApprovedPairMatching     int                  `json:"approvedPairMatching"`
	SenderMemberMatching     int                  `json:"senderMemberMatching"`
	ObservedWindowMatching   int                  `json:"observedWindowMatching"`
	EventWindowMatching      int                  `json:"eventWindowMatching"`
	CapturedRevisions        int                  `json:"capturedRevisions"`
	RevisionCapReached       bool                 `json:"revisionCapReached"`
	DistinctCapturedKeys     int                  `json:"distinctCapturedKeys"`
	SelectedTargets          int                  `json:"selectedTargets"`
	TargetCapReached         bool                 `json:"targetCapReached"`
	MissingSender            int                  `json:"missingSender"`
	EventAfterKnowledge      int                  `json:"eventAfterKnowledge"`
	VerifiedReceiptAndACK    int                  `json:"verifiedReceiptAndAckAtCapture"`
	MissingCurrentReceipt    int                  `json:"missingCurrentReceipt"`
	ACKWithoutCurrentReceipt int                  `json:"ackWithoutCurrentReceipt"`
	ReceiptAfterCutoff       int                  `json:"receiptAcceptedAfterCutoff"`
	Pending                  int                  `json:"pending"`
	Quarantined              int                  `json:"quarantined"`
	OldestEventAt            *time.Time           `json:"oldestEventAt"`
	NewestEventAt            *time.Time           `json:"newestEventAt"`
	NewestObservedAt         *time.Time           `json:"newestObservedAt"`
	NewestReceiptAt          *time.Time           `json:"newestReceiptAt"`
	Selection                string               `json:"selection"`
	Coverage                 string               `json:"coverage"`
	ReceiptBasis             string               `json:"receiptBasis"`
}

// History contains private source/QR/account values; never print this capture as a public summary.
type SenderCapture struct {
	Contract       string      `json:"contract"`
	EvidenceJSON   string      `json:"evidenceJson"`
	EvidenceSHA256 string      `json:"evidenceSha256"`
	History        string      `json:"history"`
	Query          senderQuery `json:"query"`
}

func senderCaptureHash(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func verifySenderCapture(ctx context.Context, tx pgx.Tx, c *Configuration, evidence *SenderCaptureEvidence) error {
	if err := verifyInspectionScope(ctx, tx, c); err != nil {
		return err
	}
	keys, _ := json.Marshal(c.fingerprints)
	var valid bool
	err := tx.QueryRow(ctx, `SELECT current_user=session_user AND NOT pg_is_in_recovery()
 AND EXISTS(SELECT FROM pg_class WHERE oid='fraud_core.transfer_outbox'::regclass AND relowner=(SELECT oid FROM pg_roles WHERE rolname=current_user))
 AND EXISTS(SELECT FROM fraud_ingest.configurations WHERE id=$1 AND consumer=$2 AND members=$3 AND mode=$4
 AND key_fingerprints=$5::jsonb AND token_contract=$6 AND expires_at=$7 AND expires_at>clock_timestamp())
 AND NOT EXISTS(SELECT FROM jsonb_each_text($5::jsonb) k LEFT JOIN fraud_ingest.token_versions v ON v.version=k.key WHERE v.fingerprint IS DISTINCT FROM k.value)
 AND (SELECT count(*)=2 AND bool_and((version=1 AND sha256=$8) OR (version=2 AND sha256=$9)) FROM fraud_ingest.schema_migrations)
 AND NOT EXISTS(SELECT FROM (VALUES('public.transfer','fraud_core_capture'),('public.transfer','fraud_core_identity'),
 ('fraud_core.transfer_outbox','immutable_source_snapshot'),('fraud_ingest.observations','immutable_observation'),
 ('fraud_ingest.observations','require_typed_receipt'),('fraud_ingest.identity_observations','immutable_identity_observation')) required(relation,trigger_name)
 WHERE NOT EXISTS(SELECT FROM pg_trigger WHERE tgrelid=required.relation::regclass AND tgname=required.trigger_name AND tgenabled='O'))
 AND EXISTS(SELECT FROM pg_index WHERE indexrelid=to_regclass('fraud_core.transfer_outbox_observation_scope_due')
 AND indrelid='fraud_core.transfer_outbox'::regclass AND indisvalid AND indisready AND indnkeyatts=4
 AND obj_description(indexrelid,'pg_class')='lmps-observation-scope-v1:'||encode(sha256(convert_to(pg_get_indexdef(indexrelid),'UTF8')),'hex')
 AND encode(sha256(convert_to(pg_get_indexdef(indexrelid),'UTF8')),'hex')=(SELECT source_index_sha256 FROM fraud_ingest.schema_migrations WHERE version=1))
 AND EXISTS(SELECT FROM pg_index WHERE indexrelid=to_regclass('fraud_core.transfer_outbox_pkey') AND indrelid='fraud_core.transfer_outbox'::regclass
 AND indisvalid AND indisready AND indisunique AND indnkeyatts=1 AND indpred IS NULL AND indexprs IS NULL AND pg_get_indexdef(indexrelid,1,true)='event_id')
 AND EXISTS(SELECT FROM pg_index WHERE indexrelid=to_regclass('fraud_core.transfer_outbox_source') AND indrelid='fraud_core.transfer_outbox'::regclass
 AND indisvalid AND indisready AND indnkeyatts=3 AND indpred IS NULL AND indexprs IS NULL
 AND pg_get_indexdef(indexrelid,1,true)='source_id' AND pg_get_indexdef(indexrelid,2,true)='source_txtime' AND pg_get_indexdef(indexrelid,3,true)='event_id')`,
		c.id, c.Consumer, c.Members, c.Mode, keys, c.TokenContract, c.ExpiresAt, schemaDigest(), typedSchemaDigest()).Scan(&valid)
	if err != nil || !valid {
		return failure("SENDER_CAPTURE_SOURCE_SCOPE_INDEX_OR_GUARD_UNAVAILABLE")
	}
	if evidence != nil {
		if tx.QueryRow(ctx, `SELECT transaction_timestamp(),pg_postmaster_start_time(),pg_current_snapshot()::text,
 (SELECT source_index_sha256 FROM fraud_ingest.schema_migrations WHERE version=1),
 encode(sha256(convert_to(pg_get_indexdef('fraud_core.transfer_outbox_pkey'::regclass),'UTF8')),'hex'),
 encode(sha256(convert_to(pg_get_indexdef('fraud_core.transfer_outbox_source'::regclass),'UTF8')),'hex')`).Scan(
			&evidence.SnapshotAt, &evidence.DatabaseInstance, &evidence.DatabaseSnapshot, &evidence.ScopeIndexSHA256, &evidence.PrefixIndexSHA256, &evidence.SourceKeyIndexSHA256) != nil {
			return failure("SENDER_CAPTURE_SNAPSHOT_UNAVAILABLE")
		}
	}
	return nil
}

// A bounded indexed prefix is a sample, never an assertion that a sender's retained history was scanned.
const senderCapturePrefix = `WITH prefix AS MATERIALIZED (
 SELECT * FROM fraud_core.transfer_outbox ORDER BY event_id DESC LIMIT 1001
), scanned AS MATERIALIZED (SELECT * FROM prefix ORDER BY event_id DESC LIMIT 1000),
 approved AS MATERIALIZED (SELECT * FROM scanned WHERE (payload->>'frommember') COLLATE "C"=ANY($1::text[])
 AND (payload->>'tomember') COLLATE "C"=ANY($1::text[])),
 sender AS MATERIALIZED (SELECT * FROM approved WHERE payload->>'frommember'=$2),
 observed AS MATERIALIZED (SELECT * FROM sender WHERE observed_at>=$3 AND observed_at<=$4),
 eligible AS MATERIALIZED (SELECT * FROM observed WHERE source_txtime>=$5::timestamp AND source_txtime<$6::timestamp)
`

// CollectSenderInput captures immutable retained revisions and receipt presence in one READ ONLY snapshot.
func CollectSenderInput(ctx context.Context, pool *pgxpool.Pool, c *Configuration, request []byte) (SenderCapture, error) {
	var out SenderCapture
	var q SenderCaptureRequest
	bad := failure("INVALID_SENDER_CAPTURE_REQUEST")
	if c == nil || pool == nil || decodeClosed(request, &q, true) != nil || q.SchemaVersion != SenderCaptureRequestContract ||
		q.ObservedFrom.IsZero() || !q.ObservedFrom.Before(q.ObservedTo) || q.ObservedTo.Sub(q.ObservedFrom) > time.Hour ||
		q.EventFrom.IsZero() || !q.EventFrom.Before(q.EventTo) || q.EventTo.Sub(q.EventFrom) > 90*24*time.Hour ||
		q.EventTo.After(q.ObservedTo) || q.EventTo.Sub(q.EventFrom) < time.Second ||
		q.MaxRevisions < 1 || q.MaxRevisions > 1000 || q.MaxTargets < 1 || q.MaxTargets > 100 {
		return out, bad
	}
	allowed := false
	for _, m := range c.Members {
		allowed = allowed || m == q.SenderMember
	}
	if !allowed {
		return out, bad
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return out, failure("SENDER_CAPTURE_READ_UNAVAILABLE")
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(ctx, "SET LOCAL statement_timeout='5s';SET LOCAL lock_timeout='1s';SET LOCAL timezone='UTC'"); err != nil {
		return out, failure("SENDER_CAPTURE_READ_UNAVAILABLE")
	}
	e := SenderCaptureEvidence{Contract: SenderCaptureContract, Configuration: c.id, Mode: c.Mode, Request: q,
		ProducerSHA256: producerDigest, IntakeSHA256: schemaDigest(), TypedSHA256: typedSchemaDigest(),
		Selection: "LATEST_1000_GLOBAL_EVENT_IDS_THEN_APPROVED_PAIR_SENDER_OBSERVED_AND_EVENT_WINDOWS;NEWEST_EVENT_ID_DISTINCT_KEYS",
		Coverage:  "UNVERIFIED", ReceiptBasis: "PRESENCE_AT_CAPTURE_NOT_HISTORICAL_ACK_OR_WINDOW_COMPLETENESS"}
	if err = verifySenderCapture(ctx, tx, c, &e); err != nil {
		return out, err
	}
	if q.ObservedTo.After(e.SnapshotAt) {
		return out, bad
	}
	args := []any{c.Members, q.SenderMember, q.ObservedFrom, q.ObservedTo, q.EventFrom.UTC().Add(7 * time.Hour), q.EventTo.UTC().Add(7 * time.Hour)}
	var prefixCount int
	if tx.QueryRow(ctx, senderCapturePrefix+`SELECT (SELECT count(*) FROM prefix),(SELECT count(*) FROM scanned),
 (SELECT count(*) FROM approved),(SELECT count(*) FROM sender),(SELECT count(*) FROM observed),(SELECT count(*) FROM eligible)`, args...).Scan(
		&prefixCount, &e.GlobalScanned, &e.ApprovedPairMatching, &e.SenderMemberMatching, &e.ObservedWindowMatching, &e.EventWindowMatching) != nil {
		return out, failure("SENDER_CAPTURE_QUERY_UNAVAILABLE")
	}
	e.GlobalPrefixCapped = prefixCount > 1000
	rows, err := tx.Query(ctx, senderCapturePrefix+`SELECT e.source_id,e.source_txtime,e.observed_at,
 CASE WHEN octet_length(e.payload::text)<=65536 THEN e.payload ELSE '{}'::jsonb END,
 e.processed_at IS NOT NULL,e.quarantined_at IS NOT NULL,o.event_id IS NOT NULL,o.accepted_at,
 COALESCE(o.source_id=e.source_id AND o.source_txtime=e.source_txtime AND o.source_digest=sha256(convert_to(e.payload::text,'UTF8'))
 AND o.financial_state='UNKNOWN' AND o.mapping_version='UNMAPPED' AND i.contract_version='lmps-source-identity-v2'
 AND i.from_member=e.payload->>'frommember' AND i.to_member=e.payload->>'tomember'
 AND i.source_to_type IS NOT DISTINCT FROM e.payload->>'totype' AND i.source_qr_type IS NOT DISTINCT FROM e.payload->>'qrtype'
 AND i.mapping_status='UNMAPPED' AND NOT i.account_verified,false),i.sender_kind,i.receiver_kind,i.qr_structure
 FROM eligible e LEFT JOIN fraud_ingest.observations o ON o.observed_at=e.observed_at AND o.event_id=e.event_id AND o.configuration=$7
 LEFT JOIN fraud_ingest.identity_observations i ON i.observed_at=o.observed_at AND i.event_id=o.event_id
 ORDER BY e.event_id DESC LIMIT $8`, append(args, c.id, q.MaxRevisions+1)...)
	if err != nil {
		return out, failure("SENDER_CAPTURE_QUERY_UNAVAILABLE")
	}
	var body bytes.Buffer
	encoder := json.NewEncoder(&body)
	targets := []senderTarget{}
	keys := map[string]bool{}
	for rows.Next() {
		if e.CapturedRevisions == q.MaxRevisions {
			e.RevisionCapReached = true
			break
		}
		var revision sourceRevision
		var ack, quarantined, hasReceipt, verified bool
		var accepted *time.Time
		var senderKind, receiverKind, qrStructure *string
		if rows.Scan(&revision.SourceID, &revision.SourceTxTime, &revision.ObservedAt, &revision.Payload, &ack, &quarantined, &hasReceipt, &accepted, &verified, &senderKind, &receiverKind, &qrStructure) != nil {
			rows.Close()
			return out, failure("SENDER_CAPTURE_RESULT_INVALID")
		}
		f, adaptErr := AdaptSource(revision.Payload, revision.SourceID, revision.SourceTxTime, revision.ObservedAt, q.ObservedTo, c, nil, nil, e.SnapshotAt)
		if adaptErr != nil {
			rows.Close()
			return out, adaptErr
		}
		identity := AssessIdentifiers(f.Payload)
		if hasReceipt && (!verified || !ack || senderKind == nil || receiverKind == nil || qrStructure == nil ||
			*senderKind != identity.SenderKind || *receiverKind != identity.ReceiverKind || *qrStructure != identity.QRStructure) {
			rows.Close()
			return out, failure("SENDER_CAPTURE_RECEIPT_CONTRACT_MISMATCH")
		}
		e.CapturedRevisions++
		if ack && hasReceipt {
			e.VerifiedReceiptAndACK++
		}
		if !hasReceipt {
			e.MissingCurrentReceipt++
		}
		if ack && !hasReceipt {
			e.ACKWithoutCurrentReceipt++
		}
		if !ack && !quarantined {
			e.Pending++
		}
		if quarantined {
			e.Quarantined++
		}
		if f.Payload.FromAccount == nil || *f.Payload.FromAccount == "" {
			e.MissingSender++
		}
		event, validClock := senderEventTime(f)
		if !validClock {
			e.EventAfterKnowledge++
		}
		if e.OldestEventAt == nil || event.Before(*e.OldestEventAt) {
			value := event
			e.OldestEventAt = &value
		}
		if e.NewestEventAt == nil || event.After(*e.NewestEventAt) {
			value := event
			e.NewestEventAt = &value
		}
		if e.NewestObservedAt == nil || revision.ObservedAt.After(*e.NewestObservedAt) {
			value := revision.ObservedAt
			e.NewestObservedAt = &value
		}
		if accepted != nil {
			if accepted.After(q.ObservedTo) {
				e.ReceiptAfterCutoff++
			}
			if e.NewestReceiptAt == nil || accepted.After(*e.NewestReceiptAt) {
				value := *accepted
				e.NewestReceiptAt = &value
			}
		}
		key := sourceKey(f)
		if !keys[key] {
			keys[key] = true
			if len(targets) < q.MaxTargets {
				targets = append(targets, senderTarget{SourceID: f.SourceID, SourceTxTime: f.SourceTxTime.UTC()})
			} else {
				e.TargetCapReached = true
			}
		}
		if encoder.Encode(revision) != nil || body.Len() > 16*1024*1024-65536 {
			rows.Close()
			return out, failure("SENDER_CAPTURE_PRIVATE_SIZE_LIMIT")
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return out, failure("SENDER_CAPTURE_QUERY_UNAVAILABLE")
	}
	e.DistinctCapturedKeys, e.SelectedTargets = len(keys), len(targets)
	e.RecordsSHA256 = senderCaptureHash(body.Bytes())
	if err = verifySenderCapture(ctx, tx, c, nil); err != nil {
		return out, err
	}
	if tx.Commit(ctx) != nil {
		return out, failure("SENDER_CAPTURE_READ_UNAVAILABLE")
	}
	proof, _ := json.Marshal(e)
	proofHash := senderCaptureHash(proof)
	header := sourceHistoryHeader{SchemaVersion: "lmps-source-history-ndjson-v1", Mode: c.Mode, View: "SOURCE_REVISIONS_AT_KNOWLEDGE_CUTOFF",
		SourceSchemaSHA256: producerDigest, ProvenanceSHA256: proofHash, Members: c.Members, Start: q.EventFrom, TrainingEnd: q.EventFrom.Add(q.EventTo.Sub(q.EventFrom) / 2),
		HoldoutEnd: q.EventTo, KnowledgeCutoff: q.ObservedTo, Coverage: "UNVERIFIED"}
	var history bytes.Buffer
	if json.NewEncoder(&history).Encode(header) != nil {
		return out, failure("SENDER_CAPTURE_OUTPUT_UNAVAILABLE")
	}
	history.Write(body.Bytes())
	return SenderCapture{Contract: SenderCaptureContract, EvidenceJSON: string(proof), EvidenceSHA256: proofHash, History: history.String(),
		Query: senderQuery{SchemaVersion: SenderFrequencyQueryContract, Configuration: c.id, InputSHA256: senderCaptureHash(history.Bytes()), DecisionAt: q.ObservedTo, Coverage: "UNVERIFIED", Targets: targets}}, nil
}
