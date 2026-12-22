package observations

import (
	"bytes"
	"context"
	"encoding/json"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// This request is private: an exact account and source key must never appear in console summaries.
type SenderWindowRequest struct {
	SchemaVersion string    `json:"schemaVersion"`
	SenderMember  string    `json:"senderMember"`
	SenderAccount string    `json:"senderAccount"`
	SourceID      int64     `json:"sourceId"`
	SourceTxTime  time.Time `json:"sourceTxTime"`
}

type windowRevision struct {
	Fact         SourceFacts
	Revision     sourceRevision
	Receipt      bool
	ReceiptAfter bool
}

func windowIndexColumn(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '(' || r == ')' || r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, s)
}

func windowPlanUses(plan any, index string) bool {
	switch v := plan.(type) {
	case map[string]any:
		if name, ok := v["Index Name"].(string); ok && name == index {
			kind, _ := v["Node Type"].(string)
			condition, _ := v["Index Cond"].(string)
			return (kind == "Index Scan" || kind == "Index Only Scan") && strings.Contains(condition, "frommember") && strings.Contains(condition, "fromaccount") && strings.Contains(condition, "source_txtime")
		}
		for _, child := range v {
			if windowPlanUses(child, index) {
				return true
			}
		}
	case []any:
		for _, child := range v {
			if windowPlanUses(child, index) {
				return true
			}
		}
	}
	return false
}

func windowPlanBounded(plan any) bool {
	switch v := plan.(type) {
	case map[string]any:
		kind, _ := v["Node Type"].(string)
		if kind == "Seq Scan" || kind == "Bitmap Heap Scan" || kind == "Bitmap Index Scan" || kind == "Sort" || kind == "Incremental Sort" || kind == "Gather" || kind == "Gather Merge" {
			return false
		}
		for _, child := range v {
			if !windowPlanBounded(child) {
				return false
			}
		}
	case []any:
		for _, child := range v {
			if !windowPlanBounded(child) {
				return false
			}
		}
	}
	return true
}

// Bounded catalog inventory, not a scan of customer rows or automatic index installation.
func senderWindowIndexes(ctx context.Context, tx pgx.Tx) ([]SenderWindowIndex, error) {
	rows, err := tx.Query(ctx, `SELECT r.relname,pg_get_indexdef(i.indexrelid),
 i.indisvalid AND i.indisready AND NOT i.indisunique AND i.indnkeyatts=4 AND i.indpred IS NULL AND a.amname='btree' AND i.indcollation[0]='"C"'::regcollation::oid AND i.indcollation[1]='"C"'::regcollation::oid
 AND NOT EXISTS(SELECT FROM unnest(i.indclass::oid[]) op JOIN pg_opclass klass ON klass.oid=op WHERE NOT klass.opcdefault),
 CASE WHEN i.indnkeyatts=4 THEN pg_get_indexdef(i.indexrelid,1,true) ELSE '' END,CASE WHEN i.indnkeyatts=4 THEN pg_get_indexdef(i.indexrelid,2,true) ELSE '' END,
 CASE WHEN i.indnkeyatts=4 THEN pg_get_indexdef(i.indexrelid,3,true) ELSE '' END,CASE WHEN i.indnkeyatts=4 THEN pg_get_indexdef(i.indexrelid,4,true) ELSE '' END
 FROM pg_index i JOIN pg_class r ON r.oid=i.indexrelid JOIN pg_am a ON a.oid=r.relam
 WHERE i.indrelid='fraud_core.transfer_outbox'::regclass ORDER BY r.relname LIMIT 65`)
	if err != nil {
		return nil, failure("SENDER_WINDOW_INDEX_INVENTORY_UNAVAILABLE")
	}
	defer rows.Close()
	out := []SenderWindowIndex{}
	for rows.Next() {
		if len(out) == 64 {
			return nil, failure("SENDER_WINDOW_INDEX_INVENTORY_CAPPED")
		}
		var v SenderWindowIndex
		var eligible bool
		var one, two, three, four string
		if rows.Scan(&v.Name, &v.Definition, &eligible, &one, &two, &three, &four) != nil {
			return nil, failure("SENDER_WINDOW_INDEX_INVENTORY_UNAVAILABLE")
		}
		v.Usable = eligible && windowIndexColumn(one) == `payload->>'frommember'::text` && windowIndexColumn(two) == `payload->>'fromaccount'::text` && three == "source_txtime" && four == "event_id"
		out = append(out, v)
	}
	if rows.Err() != nil {
		return nil, failure("SENDER_WINDOW_INDEX_INVENTORY_UNAVAILABLE")
	}
	return out, nil
}

func readWindowKey(ctx context.Context, tx pgx.Tx, c *Configuration, key senderTarget, limit int, cutoff time.Time) ([]windowRevision, int, error) {
	rows, err := tx.Query(ctx, `WITH selected AS MATERIALIZED(
 SELECT * FROM fraud_core.transfer_outbox WHERE source_id=$1 AND source_txtime=$2::timestamp ORDER BY event_id DESC LIMIT $3)
 SELECT e.source_id,e.source_txtime,e.observed_at,CASE WHEN octet_length(e.payload::text)<=65536 THEN e.payload ELSE '{}'::jsonb END,
 e.processed_at IS NOT NULL,o.event_id IS NOT NULL,o.accepted_at,
 COALESCE(o.source_id=e.source_id AND o.source_txtime=e.source_txtime AND o.source_digest=sha256(convert_to(e.payload::text,'UTF8'))
 AND o.financial_state='UNKNOWN' AND o.mapping_version='UNMAPPED' AND i.contract_version='lmps-source-identity-v2'
 AND i.from_member=e.payload->>'frommember' AND i.to_member=e.payload->>'tomember'
 AND i.source_to_type IS NOT DISTINCT FROM e.payload->>'totype' AND i.source_qr_type IS NOT DISTINCT FROM e.payload->>'qrtype'
 AND i.mapping_status='UNMAPPED' AND NOT i.account_verified,false),i.sender_kind,i.receiver_kind,i.qr_structure
 FROM selected e LEFT JOIN fraud_ingest.observations o ON o.observed_at=e.observed_at AND o.event_id=e.event_id AND o.configuration=$4
 LEFT JOIN fraud_ingest.identity_observations i ON i.observed_at=o.observed_at AND i.event_id=o.event_id ORDER BY e.event_id DESC`, key.SourceID, key.SourceTxTime, limit, c.id)
	if err != nil {
		return nil, 0, failure("SENDER_WINDOW_REVISION_READ_UNAVAILABLE")
	}
	defer rows.Close()
	out := []windowRevision{}
	scanned := 0
	for rows.Next() {
		scanned++
		var v windowRevision
		var ack, receipt, verified bool
		var accepted *time.Time
		var sender, receiver, qr *string
		if rows.Scan(&v.Revision.SourceID, &v.Revision.SourceTxTime, &v.Revision.ObservedAt, &v.Revision.Payload, &ack, &receipt, &accepted, &verified, &sender, &receiver, &qr) != nil {
			return nil, 0, failure("SENDER_WINDOW_REVISION_INVALID")
		}
		if v.Revision.ObservedAt.After(cutoff) {
			continue
		}
		p, err := DecodeTyped(v.Revision.Payload, v.Revision.SourceID, v.Revision.SourceTxTime, c.Mode == "SYNTHETIC")
		if err != nil {
			return nil, 0, err
		}
		identity := AssessIdentifiers(p)
		if receipt && (!ack || !verified || sender == nil || receiver == nil || qr == nil || *sender != identity.SenderKind || *receiver != identity.ReceiverKind || *qr != identity.QRStructure) {
			return nil, 0, failure("SENDER_WINDOW_RECEIPT_CONTRACT_MISMATCH")
		}
		// Scope is applied after latest-revision selection; foreign payloads are never exported.
		content := p
		content.Operation = ""
		canonical, _ := json.Marshal(content)
		v.Fact = SourceFacts{Contract: SourceFactsContract, SourceID: v.Revision.SourceID, SourceTxTime: v.Revision.SourceTxTime, KnownAt: v.Revision.ObservedAt, Payload: p, Digest: senderCaptureHash(canonical)}
		v.Receipt = receipt && ack
		v.ReceiptAfter = accepted != nil && accepted.After(cutoff)
		out = append(out, v)
	}
	if rows.Err() != nil {
		return nil, 0, failure("SENDER_WINDOW_REVISION_READ_UNAVAILABLE")
	}
	return out, scanned, nil
}

func latestWindowRevision(rows []windowRevision, cutoff time.Time) (*windowRevision, bool) {
	facts := []SourceFacts{}
	for _, r := range rows {
		facts = append(facts, r.Fact)
	}
	selected, conflicts := selectRevisions(facts, cutoff)
	if conflicts != 0 {
		return nil, true
	}
	if len(selected) != 1 {
		return nil, false
	}
	for i := range rows {
		if rows[i].Fact.Digest == selected[0].Digest && rows[i].Fact.KnownAt.Equal(selected[0].KnownAt) {
			return &rows[i], false
		}
	}
	return nil, false
}

func windowFactScoped(c *Configuration, f SourceFacts) bool {
	from, to := false, false
	for _, m := range c.Members {
		from = from || *f.Payload.FromMember == m
		to = to || *f.Payload.ToMember == m
	}
	return from && to
}

const senderWindowCandidateSQL = `SELECT source_id,source_txtime,observed_at FROM fraud_core.transfer_outbox
 WHERE (payload->>'frommember') COLLATE "C"=$1 AND (payload->>'fromaccount') COLLATE "C"=$2
 AND source_txtime>=$3::timestamp AND source_txtime<=$4::timestamp
 ORDER BY source_txtime,event_id LIMIT 1001`

func CollectSenderWindow(ctx context.Context, pool *pgxpool.Pool, c *Configuration, request []byte) (SenderCapture, error) {
	var out SenderCapture
	var q SenderWindowRequest
	bad := failure("INVALID_SENDER_WINDOW_REQUEST")
	if c == nil || pool == nil || decodeClosed(request, &q, true) != nil || q.SchemaVersion != SenderWindowRequestContract ||
		!validText(q.SenderAccount, 1024) || q.SourceID < 1 || q.SourceTxTime.IsZero() || q.SourceTxTime.Nanosecond()%1000 != 0 {
		return out, bad
	}
	_, offset := q.SourceTxTime.Zone()
	if offset != 0 {
		return out, bad
	}
	allowed := false
	for _, m := range c.Members {
		allowed = allowed || m == q.SenderMember
	}
	if !allowed {
		return out, bad
	}
	tokens, err := c.tokens(q.SenderMember, q.SenderAccount)
	if err != nil {
		return out, err
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return out, failure("SENDER_WINDOW_READ_UNAVAILABLE")
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(ctx, "SET LOCAL statement_timeout='5s';SET LOCAL lock_timeout='1s';SET LOCAL timezone='UTC'"); err != nil {
		return out, failure("SENDER_WINDOW_READ_UNAVAILABLE")
	}
	var base SenderCaptureEvidence
	if err = verifySenderCapture(ctx, tx, c, &base); err != nil {
		return out, err
	}
	current := senderTarget{q.SourceID, q.SourceTxTime.UTC()}
	eventEnd := q.SourceTxTime.UTC().Add(-7 * time.Hour)
	body := SenderWindowBody{Contract: SenderWindowContract, Configuration: c.id, Mode: c.Mode, SnapshotAt: base.SnapshotAt.UTC(), DatabaseInstance: base.DatabaseInstance.UTC(), DatabaseSnapshot: base.DatabaseSnapshot,
		SenderMember: q.SenderMember, Sender: tokens[0], Current: current, EventFrom: eventEnd.Add(-300 * time.Second), EventTo: eventEnd.Add(time.Microsecond),
		ProducerSHA256: producerDigest, IntakeSHA256: schemaDigest(), TypedSHA256: typedSchemaDigest(), ScopeIndexSHA256: base.ScopeIndexSHA256, SourceKeyIndexSHA256: base.SourceKeyIndexSHA256, Indexes: []SenderWindowIndex{}, Plan: json.RawMessage("null")}
	if body.EventTo.After(body.SnapshotAt) || body.SnapshotAt.Sub(eventEnd) > 90*24*time.Hour {
		return out, bad
	}
	body.Indexes, err = senderWindowIndexes(ctx, tx)
	if err != nil {
		return out, err
	}
	for _, index := range body.Indexes {
		if index.Usable {
			body.SelectedIndex = index.Name
			break
		}
	}
	selected := map[string]windowRevision{}
	if body.SelectedIndex == "" {
		body.Gate = "SENDER_EVENT_INDEX_REVIEW_REQUIRED"
	} else {
		var plan []byte
		if tx.QueryRow(ctx, "EXPLAIN (FORMAT JSON) "+senderWindowCandidateSQL, q.SenderMember, q.SenderAccount, q.SourceTxTime.Add(-300*time.Second), q.SourceTxTime).Scan(&plan) != nil {
			return out, failure("SENDER_WINDOW_PLAN_UNAVAILABLE")
		}
		var tree any
		if len(plan) > 16384 || json.Unmarshal(plan, &tree) != nil {
			return out, failure("SENDER_WINDOW_PLAN_SIZE_OR_FORMAT_INVALID")
		}
		body.Plan, _ = json.Marshal(tree)
		body.PlanUsesIndex = windowPlanUses(tree, body.SelectedIndex) && windowPlanBounded(tree)
		if !body.PlanUsesIndex {
			body.Gate = "SENDER_EVENT_PLAN_REVIEW_REQUIRED"
		}
	}
	if body.Gate == "" {
		initial, count, err := readWindowKey(ctx, tx, c, current, 1001, body.SnapshotAt)
		if err != nil {
			return out, err
		}
		body.RevisionRows = count
		body.FutureRows += count - len(initial)
		if count > 1000 {
			body.RevisionOverflow = true
			body.Gate = "CURRENT_SOURCE_REVISION_CAP_REACHED"
		} else {
			row, conflict := latestWindowRevision(initial, body.SnapshotAt)
			if conflict || row == nil || !windowFactScoped(c, row.Fact) || row.Fact.Payload.FromAccount == nil || *row.Fact.Payload.FromMember != q.SenderMember || *row.Fact.Payload.FromAccount != q.SenderAccount {
				return out, failure("SENDER_WINDOW_CURRENT_IDENTITY_OR_REVISION_UNAVAILABLE")
			}
			if _, valid := senderEventTime(row.Fact); !valid {
				return out, failure("SENDER_WINDOW_CURRENT_CLOCK_UNAVAILABLE")
			}
			selected[sourceKey(row.Fact)] = *row
		}
	}
	if body.Gate == "" {
		rows, err := tx.Query(ctx, senderWindowCandidateSQL, q.SenderMember, q.SenderAccount, q.SourceTxTime.Add(-300*time.Second), q.SourceTxTime)
		if err != nil {
			return out, failure("SENDER_WINDOW_CANDIDATE_READ_UNAVAILABLE")
		}
		keys := map[string]senderTarget{}
		keys[sourceKey(SourceFacts{SourceID: current.SourceID, SourceTxTime: current.SourceTxTime})] = current
		for rows.Next() {
			var key senderTarget
			var known time.Time
			if rows.Scan(&key.SourceID, &key.SourceTxTime, &known) != nil {
				rows.Close()
				return out, failure("SENDER_WINDOW_CANDIDATE_INVALID")
			}
			body.CandidateRows++
			if body.CandidateRows > 1000 {
				body.CandidateOverflow = true
				break
			}
			if known.After(body.SnapshotAt) {
				body.FutureRows++
				continue
			}
			if key.SourceID == current.SourceID && key.SourceTxTime.Equal(current.SourceTxTime) {
				body.CandidateCurrentSeen = true
			}
			keys[sourceKey(SourceFacts{SourceID: key.SourceID, SourceTxTime: key.SourceTxTime})] = key
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return out, failure("SENDER_WINDOW_CANDIDATE_READ_UNAVAILABLE")
		}
		body.CandidateKeys = len(keys)
		if !body.CandidateCurrentSeen && !body.CandidateOverflow {
			body.Gate = "CURRENT_SOURCE_OUTSIDE_SENDER_INDEX_RESULT"
		}
		ordered := make([]string, 0, len(keys))
		for key := range keys {
			ordered = append(ordered, key)
		}
		sort.Strings(ordered)
		for _, key := range ordered {
			if _, ok := selected[key]; ok {
				body.ExaminedKeys++
				continue
			}
			remaining := 1000 - body.RevisionRows
			if remaining <= 0 {
				body.RevisionOverflow = true
				break
			}
			versions, count, err := readWindowKey(ctx, tx, c, keys[key], remaining+1, body.SnapshotAt)
			if err != nil {
				return out, err
			}
			body.RevisionRows += count
			body.FutureRows += count - len(versions)
			if count > remaining {
				body.RevisionOverflow = true
				break
			}
			body.ExaminedKeys++
			row, conflict := latestWindowRevision(versions, body.SnapshotAt)
			if conflict {
				body.ConflictingKeys++
				continue
			}
			if row == nil {
				body.FutureRows++
				continue
			}
			if !windowFactScoped(c, row.Fact) {
				body.ExcludedScopeKeys++
				continue
			}
			if row.Fact.Payload.FromAccount == nil || *row.Fact.Payload.FromAccount == "" {
				body.Gate = "LATEST_SENDER_IDENTITY_UNAVAILABLE"
				continue
			}
			if *row.Fact.Payload.FromMember != q.SenderMember || *row.Fact.Payload.FromAccount != q.SenderAccount {
				body.ExcludedSenderKeys++
				continue
			}
			selected[key] = *row
		}
	}
	var records bytes.Buffer
	encoder := json.NewEncoder(&records)
	ordered := make([]string, 0, len(selected))
	for key := range selected {
		ordered = append(ordered, key)
	}
	sort.Strings(ordered)
	for _, key := range ordered {
		row := selected[key]
		if _, valid := senderEventTime(row.Fact); !valid {
			body.Gate = "EVENT_CLOCK_CONSISTENCY_UNAVAILABLE"
		}
		if row.Receipt {
			body.VerifiedReceiptAndACK++
		} else {
			body.MissingCurrentReceipt++
		}
		if row.ReceiptAfter {
			body.ReceiptAfterCutoff++
		}
		if encoder.Encode(row.Revision) != nil || records.Len() > 16*1024*1024-65536 {
			return out, failure("SENDER_WINDOW_PRIVATE_SIZE_LIMIT")
		}
	}
	body.CapturedRevisions = len(selected)
	body.RecordsSHA256 = senderCaptureHash(records.Bytes())
	body.PlanSHA256 = senderCaptureHash(body.Plan)
	if err = verifySenderCapture(ctx, tx, c, nil); err != nil {
		return out, err
	}
	if tx.Commit(ctx) != nil {
		return out, failure("SENDER_WINDOW_READ_UNAVAILABLE")
	}
	evidence, err := signSenderWindow(c, body)
	if err != nil {
		return out, err
	}
	proofHash := senderCaptureHash(evidence)
	header := sourceHistoryHeader{SchemaVersion: "lmps-source-history-ndjson-v1", Mode: c.Mode, View: "SOURCE_REVISIONS_AT_KNOWLEDGE_CUTOFF", SourceSchemaSHA256: producerDigest, ProvenanceSHA256: proofHash, Members: c.Members,
		Start: body.EventFrom, TrainingEnd: body.EventFrom.Add(body.EventTo.Sub(body.EventFrom) / 2), HoldoutEnd: body.EventTo, KnowledgeCutoff: body.SnapshotAt, Coverage: "UNVERIFIED"}
	var history bytes.Buffer
	json.NewEncoder(&history).Encode(header)
	history.Write(records.Bytes())
	targets := []senderTarget{}
	if _, ok := selected[sourceKey(SourceFacts{SourceID: current.SourceID, SourceTxTime: current.SourceTxTime})]; ok {
		targets = append(targets, current)
	}
	return SenderCapture{Contract: SenderWindowContract, EvidenceJSON: string(evidence), EvidenceSHA256: proofHash, History: history.String(), Query: senderQuery{SchemaVersion: SenderFrequencyQueryContract, Configuration: c.id, InputSHA256: senderCaptureHash(history.Bytes()), DecisionAt: body.SnapshotAt, Coverage: "UNVERIFIED", Targets: targets}}, nil
}
