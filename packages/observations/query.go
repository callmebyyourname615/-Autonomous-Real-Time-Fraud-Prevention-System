package observations

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type queryCursor struct {
	Version       int       `json:"version"`
	Configuration string    `json:"configuration"`
	Instance      string    `json:"instance"`
	IssuedAt      time.Time `json:"issuedAt"`
	Query         CoreQuery `json:"query"`
	Anchor        string    `json:"anchor"`
	Before        string    `json:"before"`
}

func queryID(namespace string, parts ...string) string {
	b, _ := json.Marshal(parts)
	return namespace + "_" + base64.RawURLEncoding.EncodeToString(b)
}

func querySourceID(c *Configuration, id string) (*int64, *time.Time, error) {
	const prefix = "lmps.source.transaction.v1_"
	if len(id) > 2048 || !strings.HasPrefix(id, prefix) {
		return nil, nil, failure("CORE_QUERY_INVALID")
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(id, prefix))
	var parts []string
	if err != nil || json.Unmarshal(b, &parts) != nil || len(parts) != 3 || parts[0] != c.Database {
		return nil, nil, failure("CORE_QUERY_INVALID")
	}
	n, err := strconv.ParseInt(parts[1], 10, 64)
	t, wallErr := parseWall(parts[2])
	if err != nil || n < 1 || wallErr != nil || queryID("lmps.source.transaction.v1", c.Database, strconv.FormatInt(n, 10), t.Format("2006-01-02T15:04:05.000000")) != id {
		return nil, nil, failure("CORE_QUERY_INVALID")
	}
	return &n, &t, nil
}

func queryMAC(c *Configuration, b []byte) []byte {
	m := hmac.New(sha256.New, c.Keys[0].secret)
	m.Write([]byte(CoreQueryContract + "\x00cursor\x00"))
	m.Write(b)
	return m.Sum(nil)
}

func encodeQueryCursor(c *Configuration, cursor queryCursor) string {
	b, _ := json.Marshal(cursor)
	return base64.RawURLEncoding.EncodeToString(b) + "." + base64.RawURLEncoding.EncodeToString(queryMAC(c, b))
}

func decodeQueryCursor(c *Configuration, raw string, qc queryContext) (queryCursor, error) {
	var cursor queryCursor
	parts := strings.Split(raw, ".")
	if len(raw) > 8192 || len(parts) != 2 {
		return cursor, failure("CORE_QUERY_RESYNC_REQUIRED")
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	sig, sigErr := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil || sigErr != nil || !hmac.Equal(sig, queryMAC(c, b)) || decodeClosed(b, &cursor, true) != nil ||
		cursor.Version != 1 || cursor.Configuration != cursorBinding(c, qc) || cursor.Instance != qc.Instance ||
		cursor.IssuedAt.After(qc.SnapshotAt) || qc.SnapshotAt.Sub(cursor.IssuedAt) > 15*time.Minute {
		return cursor, failure("CORE_QUERY_RESYNC_REQUIRED")
	}
	return cursor, nil
}

func normalizeCoreQuery(q CoreQuery, snapshot time.Time) (CoreQuery, error) {
	if q.Resource != "transactions" && q.Resource != "transaction" && q.Resource != "overview" && q.Resource != "health" && q.Resource != "capabilities" {
		return q, failure("CORE_QUERY_INVALID")
	}
	if q.View == "" {
		q.View = "CURRENT"
	}
	if q.View != "CURRENT" && q.View != "EVENT_HISTORY" || q.Limit < 0 || q.Limit > 100 || q.MaxAgeSeconds < 0 || q.MaxAgeSeconds > 604800 ||
		(q.Reference != "" && !validText(q.Reference, 200)) || (q.Member != "" && !validText(q.Member, 1024)) {
		return q, failure("CORE_QUERY_INVALID")
	}
	if q.Limit == 0 {
		q.Limit = 50
	}
	if q.Resource == "transaction" {
		if q.EntityID == "" {
			return q, failure("CORE_QUERY_INVALID")
		}
		// Detail authorization is independent of list/search filters; its retained-evidence horizon is explicit.
		q.View, q.Member, q.Reference, q.From, q.To = "CURRENT", "", "", snapshot.Add(-90*24*time.Hour).Format(time.RFC3339Nano), snapshot.Format(time.RFC3339Nano)
	}
	if q.From == "" {
		q.From = snapshot.Add(-time.Hour).Format(time.RFC3339Nano)
	}
	if q.To == "" {
		q.To = snapshot.Format(time.RFC3339Nano)
	}
	f, e1 := time.Parse(time.RFC3339Nano, q.From)
	t, e2 := time.Parse(time.RFC3339Nano, q.To)
	if e1 != nil || e2 != nil || !t.After(f) || t.Sub(f) > 90*24*time.Hour || t.After(snapshot) {
		return q, failure("CORE_QUERY_INVALID")
	}
	q.From, q.To = f.UTC().Format(time.RFC3339Nano), t.UTC().Format(time.RFC3339Nano)
	return q, nil
}

func queryFailure(r CoreQueryResponse, err error) (CoreQueryResponse, error) {
	code := "CORE_QUERY_SOURCE_UNAVAILABLE"
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "42501" {
		code = "CORE_QUERY_NOT_AUTHORIZED"
	} else {
		for _, known := range []string{"CORE_QUERY_INVALID", "CORE_QUERY_NOT_AUTHORIZED", "CORE_QUERY_RESYNC_REQUIRED", "CORE_QUERY_RECEIPT_CONTRACT_MISMATCH"} {
			if err != nil && err.Error() == known || pg != nil && pg.Message == known {
				code = known
				break
			}
		}
	}
	state := "SOURCE_UNAVAILABLE"
	if code == "CORE_QUERY_NOT_AUTHORIZED" {
		state = "NOT_AUTHORIZED"
	} else if code == "CORE_QUERY_INVALID" {
		state = "INVALID_QUERY"
	} else if code == "CORE_QUERY_RESYNC_REQUIRED" {
		state = "RESYNC_REQUIRED"
	}
	r.State, r.Data = state, nil
	r.Error = &CoreQueryError{Code: code, Message: "The bounded Core query could not be completed.", Retryable: state == "SOURCE_UNAVAILABLE"}
	return r, failure(code)
}

func queryRead(ctx context.Context, tx pgx.Tx, c *Configuration, q CoreQuery, before, anchor int64, authority *QueryAuthority) (queryRows, error) {
	var rows queryRows
	var sid *int64
	var st *time.Time
	var err error
	if q.EntityID != "" {
		sid, st, err = querySourceID(c, q.EntityID)
		if err != nil {
			return rows, err
		}
	}
	from, _ := time.Parse(time.RFC3339Nano, q.From)
	to, _ := time.Parse(time.RFC3339Nano, q.To)
	var data []byte
	if authority == nil {
		err = tx.QueryRow(ctx, "SELECT fraud_query.read($1,$2,$3,$4,$5,$6,$7,$8::bigint,$9::timestamp,$10,$11)",
			c.id, q.Resource, q.View, from, to, before, anchor, sid, st, q.Reference, q.Member).Scan(&data)
	} else {
		err = tx.QueryRow(ctx, "SELECT fraud_query.read_scoped($1,$2,$3,$4,$5,$6,$7,$8::bigint,$9::timestamp,$10,$11,$12,$13)",
			c.id, q.Resource, q.View, from, to, before, anchor, sid, st, q.Reference, q.Member, authority.Members, authority.Capabilities).Scan(&data)
	}
	if err != nil {
		return rows, err
	}
	if json.Unmarshal(data, &rows) != nil || len(rows.Items) > 1000 {
		return rows, failure("CORE_QUERY_SOURCE_UNAVAILABLE")
	}
	return rows, nil
}

func queryTransaction(c *Configuration, q CoreQuery, e queryEvent) (SourceTransaction, error) {
	r := SourceTransaction{Namespace: "lmps.source.transaction.v1", SourceSystem: "lmps.transfer/" + c.Database,
		SourceID: e.SourceID, SourceWallTime: e.SourceWallTime, SourceTimezone: "UNAVAILABLE", EventID: e.EventID,
		SourceDigest: e.SourceDigest, ObservedAt: e.ObservedAt, View: q.View, Preparation: e.Preparation,
		FinancialState: "UNKNOWN", AccountMapping: "UNAVAILABLE", AccountData: "MASKED", RiskFacts: "UNAVAILABLE", DispatchOutcome: "UNAVAILABLE", FactState: "AVAILABLE"}
	r.ID = queryID(r.Namespace, c.Database, e.SourceID, e.SourceWallTime)
	r.RevisionID = queryID("lmps.source.event.v1", c.Database, e.EventID, e.ObservedAt.UTC().Format(time.RFC3339Nano))
	var preparation map[string]any
	if json.Unmarshal(e.Preparation, &preparation) == nil && preparation["state"] == "BLOCKED" {
		preparation["namespace"] = "lmps.source.preparation.v1"
		preparation["id"] = queryID("lmps.source.preparation.v1", c.id, e.EventID, e.ObservedAt.UTC().Format(time.RFC3339Nano))
		preparation["sourceRevisionId"] = r.RevisionID
		r.Preparation, _ = json.Marshal(preparation)
	}
	r.Receipt = map[string]any{"namespace": "lmps.intake.receipt.v1", "id": nil, "state": "UNAVAILABLE", "reason": "NO_CURRENT_SCOPE_RECEIPT", "sourceAck": e.SourceAck}
	if e.ReceiptAt != nil {
		if !e.ReceiptVerified || !e.SourceAck || e.ReceiptConfiguration == nil || *e.ReceiptConfiguration != c.id {
			return r, failure("CORE_QUERY_RECEIPT_CONTRACT_MISMATCH")
		}
		r.Receipt = map[string]any{"namespace": "lmps.intake.receipt.v1", "id": queryID("lmps.intake.receipt.v1", c.id, e.EventID, e.ObservedAt.UTC().Format(time.RFC3339Nano)),
			"state": "VERIFIED_TYPED", "acceptedAt": e.ReceiptAt, "configuration": c.id, "sourceAck": true, "financialState": "UNKNOWN"}
	} else if e.SourceAck {
		r.Receipt["reason"] = "ACK_WITHOUT_CURRENT_SCOPE_RECEIPT"
	}
	n, err := strconv.ParseInt(e.SourceID, 10, 64)
	t, wallErr := parseWall(e.SourceWallTime)
	p, decodeErr := DecodeTyped(e.Payload, n, t, c.Mode == "SYNTHETIC")
	if err != nil || wallErr != nil || decodeErr != nil {
		r.FactState = "UNAVAILABLE"
		r.Amount, r.Fee = SourceMoney{State: "UNAVAILABLE", Basis: "INVALID_SOURCE_ENVELOPE"}, SourceMoney{State: "UNAVAILABLE", Basis: "INVALID_SOURCE_ENVELOPE"}
		return r, nil
	}
	r.Reference, r.FromMember, r.ToMember = p.Reference, p.FromMember, p.ToMember
	for _, pair := range []struct {
		value  *string
		target *SourceMoney
	}{{p.Amount, &r.Amount}, {p.Fee, &r.Fee}} {
		state := "UNAVAILABLE"
		if pair.value != nil && p.Currency != nil {
			state = "SOURCE_DECLARED"
		}
		*pair.target = SourceMoney{Decimal: pair.value, Currency: p.Currency, State: state, Basis: "SOURCE_DECLARATION_UNVERIFIED_UNITS"}
	}
	r.SourceFlags = map[string]any{"basis": "RAW_UNMAPPED_SOURCE_FLAGS", "result": p.Result, "shouldRevert": p.ReversalCode,
		"isReconciled": p.IsReconciled, "isSettled": p.IsSettled, "settlementWallTime": p.SettleTime}
	return r, nil
}

func queryPage(c *Configuration, q CoreQuery, qc queryContext, rows queryRows) ([]SourceTransaction, QueryCoverage, *string, error) {
	n := len(rows.Items)
	if n > q.Limit {
		n = q.Limit
	}
	items := make([]SourceTransaction, 0, n)
	for _, e := range rows.Items[:n] {
		v, err := queryTransaction(c, q, e)
		if err != nil {
			return nil, QueryCoverage{}, nil, err
		}
		items = append(items, v)
	}
	coverage := queryCoverage(q, rows, n)
	var next *string
	if coverage.Truncated {
		before := rows.ScanLast
		if len(rows.Items) > n {
			before = rows.Items[n-1].EventID
		}
		if before != "0" {
			value := encodeQueryCursor(c, queryCursor{Version: 1, Configuration: cursorBinding(c, qc), Instance: qc.Instance, IssuedAt: qc.SnapshotAt, Query: q, Anchor: rows.Anchor, Before: before})
			next = &value
		}
	}
	return items, coverage, next, nil
}

func queryCoverage(q CoreQuery, rows queryRows, returned int) QueryCoverage {
	basis := "CURRENT_SOURCE_RECORDS"
	if q.View == "EVENT_HISTORY" {
		basis = "RETAINED_SOURCE_EVENTS_NOT_PAYMENTS"
	}
	reasons := []string{}
	if rows.ProjectionUnavailable {
		reasons = append(reasons, "CURRENT_HEAD_UNAVAILABLE_OR_MISMATCH")
	}
	return QueryCoverage{Basis: basis, From: q.From, To: q.To, ScanLimit: 1000, PageLimit: q.Limit,
		Returned: strconv.Itoa(returned), Truncated: !rows.ScanComplete || len(rows.Items) > returned,
		RemainingScanComplete: rows.ScanComplete && len(rows.Items) <= returned, Retention: "UNAVAILABLE", KnownAtTimeHistory: "UNAVAILABLE", Consistency: "LIVE_KEYSET_ANCHORED_NOT_FROZEN",
		CountMeaning: "EXACT_RETURNED_SAMPLE_COUNTS_NOT_SCOPE_TOTALS", ScopedTotals: "UNAVAILABLE", UnavailableReasons: reasons}
}

func queryFreshness(snapshot time.Time, source, receipt *time.Time, maxAge int) QueryFreshness {
	f := QueryFreshness{State: "UNAVAILABLE", Reason: "NO_SCOPED_SOURCE_IN_SAMPLE", SourceObserved: source, ReceiptAccepted: receipt}
	if maxAge > 0 {
		f.MaxAgeSeconds = &maxAge
	}
	if receipt != nil && !receipt.After(snapshot) {
		value := strconv.FormatInt(int64(snapshot.Sub(*receipt)/time.Second), 10)
		f.ReceiptAge = &value
	}
	if source != nil {
		if source.After(snapshot) {
			f.Reason = "FUTURE_SOURCE_CLOCK"
			return f
		}
		value := strconv.FormatInt(int64(snapshot.Sub(*source)/time.Second), 10)
		f.SourceAge, f.State, f.Reason = &value, "AGE_ONLY", "FRESHNESS_POLICY_UNAVAILABLE"
		if maxAge > 0 {
			f.State, f.Reason = "WITHIN_REQUESTED_AGE", "CALLER_BOUND_NOT_PRODUCTION_SLO"
			if snapshot.Sub(*source) > time.Duration(maxAge)*time.Second {
				f.State = "STALE"
			}
		}
	}
	return f
}

// QueryCore executes only fixed, bounded, authorized read models, independently of a browser or HTTP server.
func QueryCore(ctx context.Context, pool *pgxpool.Pool, c *Configuration, q CoreQuery) (CoreQueryResponse, error) {
	return queryCore(ctx, pool, c, q, nil)
}

func queryCore(ctx context.Context, pool *pgxpool.Pool, c *Configuration, q CoreQuery, authority *QueryAuthority) (CoreQueryResponse, error) {
	id, err := leaseToken()
	r := CoreQueryResponse{Contract: CoreQueryContract, RequestID: id}
	if err != nil || c == nil || len(c.Keys) == 0 || len(c.Keys[0].secret) != 32 {
		return queryFailure(r, failure("CORE_QUERY_NOT_AUTHORIZED"))
	}
	if pool == nil {
		return queryFailure(r, failure("CORE_QUERY_SOURCE_UNAVAILABLE"))
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return queryFailure(r, err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		_ = tx.Rollback(cleanup)
	}()
	if _, err = tx.Exec(ctx, "SET LOCAL statement_timeout='5s'; SET LOCAL lock_timeout='1s'"); err != nil {
		return queryFailure(r, err)
	}
	var data []byte
	var qc queryContext
	if authority == nil {
		err = tx.QueryRow(ctx, "SELECT fraud_query.context($1,$2)", c.id, q.Resource).Scan(&data)
	} else {
		err = tx.QueryRow(ctx, "SELECT fraud_query.context_scoped($1,$2,$3,$4)", c.id, q.Resource, authority.Members, authority.Capabilities).Scan(&data)
	}
	if err != nil {
		return queryFailure(r, err)
	}
	if json.Unmarshal(data, &qc) != nil || qc.QuerySchema != queryDigest() || qc.Configuration != c.id || qc.Mode != c.Mode {
		return queryFailure(r, failure("CORE_QUERY_SOURCE_UNAVAILABLE"))
	}
	if authority != nil {
		if qc.QueryScopeSchema != queryScopeDigest() {
			return queryFailure(r, failure("CORE_QUERY_SOURCE_UNAVAILABLE"))
		}
		qc.cursorBinding = authorityBinding(c, authority)
		if authority.ExpiresAt.Before(qc.ExpiresAt) {
			qc.ExpiresAt = authority.ExpiresAt
		}
	}
	before, anchor := int64(0), int64(0)
	if q.Cursor != "" {
		cursor, err := decodeQueryCursor(c, q.Cursor, qc)
		if err != nil {
			return queryFailure(r, err)
		}
		requested := q
		if (requested.Resource != cursor.Query.Resource) || (requested.View != "" && requested.View != cursor.Query.View) ||
			(requested.From != "" && requested.From != cursor.Query.From) || (requested.To != "" && requested.To != cursor.Query.To) ||
			(requested.Reference != "" && requested.Reference != cursor.Query.Reference) || (requested.Member != "" && requested.Member != cursor.Query.Member) ||
			(requested.EntityID != "" && requested.EntityID != cursor.Query.EntityID) || (requested.Limit != 0 && requested.Limit != cursor.Query.Limit) ||
			(requested.MaxAgeSeconds != 0 && requested.MaxAgeSeconds != cursor.Query.MaxAgeSeconds) {
			return queryFailure(r, failure("CORE_QUERY_RESYNC_REQUIRED"))
		}
		q = cursor.Query
		before, err = strconv.ParseInt(cursor.Before, 10, 64)
		if err != nil || before < 1 {
			return queryFailure(r, failure("CORE_QUERY_RESYNC_REQUIRED"))
		}
		anchor, err = strconv.ParseInt(cursor.Anchor, 10, 64)
		if err != nil || anchor < before {
			return queryFailure(r, failure("CORE_QUERY_RESYNC_REQUIRED"))
		}
	}
	q.Cursor = ""
	q, err = normalizeCoreQuery(q, qc.SnapshotAt)
	if err != nil {
		return queryFailure(r, err)
	}
	r.Metadata = &CoreQueryMetadata{Mode: qc.Mode, SnapshotAt: qc.SnapshotAt, Configuration: cursorBinding(c, qc), Members: qc.Members, ScopeExpires: qc.ExpiresAt}
	if q.Resource == "capabilities" {
		r.State, r.Data = "AVAILABLE", coreCapabilities(qc)
		r.Metadata.Coverage = QueryCoverage{Basis: "SERVER_CAPABILITY_REGISTRY", Retention: "NOT_APPLICABLE", KnownAtTimeHistory: "NOT_APPLICABLE", Consistency: "TRANSACTION_SNAPSHOT", RemainingScanComplete: true,
			CountMeaning: "SERVER_REGISTRY_NOT_SOURCE_COUNTS", ScopedTotals: "NOT_APPLICABLE", UnavailableReasons: []string{}}
		r.Metadata.Freshness = QueryFreshness{State: "NOT_APPLICABLE", Reason: "CONFIGURATION_AND_CAPABILITY_SNAPSHOT"}
	} else {
		rows, err := queryRead(ctx, tx, c, q, before, anchor, authority)
		if err != nil {
			return queryFailure(r, err)
		}
		r.State = "AVAILABLE"
		var source, receipt *time.Time
		for _, e := range rows.Items {
			if source == nil || e.ObservedAt.After(*source) {
				v := e.ObservedAt
				source = &v
			}
			if e.ReceiptAt != nil && (receipt == nil || e.ReceiptAt.After(*receipt)) {
				receipt = e.ReceiptAt
			}
		}
		if q.Resource == "transactions" || q.Resource == "transaction" {
			items, coverage, next, err := queryPage(c, q, qc, rows)
			if err != nil {
				return queryFailure(r, err)
			}
			r.Data, r.Metadata.Coverage, r.Metadata.NextCursor = items, coverage, next
			if len(items) == 0 {
				r.State = "EMPTY"
				if coverage.Truncated {
					r.State = "FACT_UNAVAILABLE"
				}
			}
			if q.Resource == "transaction" {
				if len(items) == 0 {
					r.State, r.Data = "NOT_FOUND", nil
					if rows.ProjectionUnavailable {
						r.State = "FACT_UNAVAILABLE"
					} else {
						r.Metadata.Coverage = QueryCoverage{Basis: "AUTHORIZED_DETAIL_LOOKUP", From: q.From, To: q.To, Returned: "0", Retention: "UNAVAILABLE", KnownAtTimeHistory: "UNAVAILABLE", Consistency: "TRANSACTION_SNAPSHOT", ScopedTotals: "UNAVAILABLE", CountMeaning: "NON_ENUMERATING_DETAIL", UnavailableReasons: []string{}}
					}
					r.Metadata.NextCursor = nil
				} else {
					historyQuery := q
					historyQuery.Resource, historyQuery.View = "transactions", "EVENT_HISTORY"
					history, err := queryRead(ctx, tx, c, historyQuery, 0, anchor, authority)
					if err != nil {
						return queryFailure(r, err)
					}
					historyItems, historyCoverage, historyCursor, err := queryPage(c, historyQuery, qc, history)
					if err != nil {
						return queryFailure(r, err)
					}
					r.Data = map[string]any{"transaction": items[0], "history": historyItems, "historyCoverage": historyCoverage, "historyCursor": historyCursor}
					r.Metadata.NextCursor = nil
				}
			}
		} else {
			if value, ok := rows.Data["receiptContractMismatch"].(string); ok && value != "0" {
				return queryFailure(r, failure("CORE_QUERY_RECEIPT_CONTRACT_MISMATCH"))
			}
			r.Data = rows.Data
			r.Metadata.Coverage = queryCoverage(q, rows, 0)
			r.Metadata.Coverage.PageLimit = 1000
			r.Metadata.Coverage.Returned, _ = rows.Data["records"].(string)
			r.Metadata.Coverage.Truncated, r.Metadata.Coverage.RemainingScanComplete = !rows.ScanComplete, rows.ScanComplete
			for key, target := range map[string]**time.Time{"newestSourceObservedAt": &source, "newestReceiptAt": &receipt} {
				if value, ok := rows.Data[key].(string); ok {
					if parsed, err := time.Parse(time.RFC3339Nano, value); err == nil {
						*target = &parsed
					}
				}
			}
			if rows.Data["records"] == "0" {
				r.State = "EMPTY"
				if !rows.ScanComplete {
					r.State = "FACT_UNAVAILABLE"
				}
			}
			r.Metadata.Coverage.Basis += "_BOUNDED_SAMPLE_AGGREGATES"
			if !rows.ScanComplete && rows.ScanLast != "0" {
				value := encodeQueryCursor(c, queryCursor{Version: 1, Configuration: cursorBinding(c, qc), Instance: qc.Instance, IssuedAt: qc.SnapshotAt, Query: q, Anchor: rows.Anchor, Before: rows.ScanLast})
				r.Metadata.NextCursor = &value
			}
			rows.Data["unsupportedFacts"] = unsupportedQueryFacts()
			if q.Resource == "overview" {
				attention := []map[string]string{{"code": "REAL_RULESET_UNAVAILABLE", "state": "BLOCKED", "resource": "capabilities"}}
				if value, ok := rows.Data["receiptUnavailable"].(string); ok && value != "0" {
					attention = append(attention, map[string]string{"code": "CURRENT_SCOPE_RECEIPT_UNAVAILABLE_IN_SAMPLE", "state": "FACT_UNAVAILABLE", "resource": "transactions"})
				}
				links := []map[string]any{}
				for _, resource := range []string{"transactions", "health", "capabilities"} {
					cap := resource + ".read"
					allowed := false
					for _, effective := range qc.Capabilities {
						if effective == cap {
							allowed = true
						}
					}
					links = append(links, map[string]any{"resource": resource, "requiredCapability": cap, "serviceAllowed": allowed})
				}
				rows.Data["attention"], rows.Data["links"] = attention, links
				rows.Data["telemetry"] = map[string]string{"state": "UNAVAILABLE", "reason": "SEPARATE_HEALTH_CAPABILITY_QUERY_REQUIRED"}
			}
		}
		if rows.ProjectionUnavailable {
			r.State = "FACT_UNAVAILABLE"
		}
		r.Metadata.Freshness = queryFreshness(qc.SnapshotAt, source, receipt, q.MaxAgeSeconds)
		if r.State == "AVAILABLE" && r.Metadata.Freshness.State == "STALE" {
			r.State = "STALE"
		}
	}
	if tx.Commit(ctx) != nil {
		return queryFailure(r, failure("CORE_QUERY_SOURCE_UNAVAILABLE"))
	}
	return r, nil
}

func unsupportedQueryFacts() map[string]any {
	return map[string]any{"financialOutcome": "UNKNOWN", "canonicalAccounts": "UNAVAILABLE", "riskFacts": "UNAVAILABLE", "score": nil,
		"gatewayAction": nil, "dispatchOutcome": "UNAVAILABLE", "economicPaymentCount": nil, "fraudCount": nil, "gatewayRequestCount": nil, "gatewayDecisionCount": nil, "caseCount": nil, "deliveryCount": nil, "productionSLO": "UNAVAILABLE"}
}

func coreCapabilities(qc queryContext) map[string]any {
	resources := map[string]any{}
	for resource, capability := range map[string]string{"transactions": "transactions.read", "transaction": "transactions.read", "overview": "overview.read", "health": "health.read", "capabilities": "capabilities.read"} {
		allowed := false
		for _, effective := range qc.Capabilities {
			if effective == capability {
				allowed = true
			}
		}
		resources[resource] = map[string]any{"capability": capability, "serviceAllowed": allowed, "handler": "QueryCore", "readOnly": true}
	}
	return map[string]any{"transport": "INTERNAL_APPLICATION_HANDLER_AND_WORKER_CLI", "httpNamespace": "/api/portal/v1", "httpImplemented": false,
		"resources": resources, "dataModes": []string{"SYNTHETIC", "OBSERVATION_SHADOW"},
		"queryLimits":                  map[string]any{"historyDays": 90, "pageRows": 100, "scanEvents": 1000, "overflowSentinels": 1, "statementSeconds": 5, "lockSeconds": 1, "handlerSeconds": 6, "cursorMinutes": 15},
		"factRegistry":                 map[string]string{"sourceLineage": "SCOPED_RETAINED_SOURCE_KEYS", "sourceMoney": "EXACT_SOURCE_DECLARATIONS_UNVERIFIED_UNITS", "receipt": "CURRENT_CONFIGURATION_VERIFIED_TYPED_RECEIPT_AND_ACK", "preparation": "MATCHING_RECEIPT_DIGEST_AND_SOURCE_EVENT", "currentProjection": "LATEST_RETAINED_EVENT_AND_MATCHING_SOURCE_HEAD", "businessTimezone": "UNAVAILABLE", "financialOutcome": "UNKNOWN", "accountIdentity": "UNAVAILABLE", "riskAndGatewayDecision": "UNAVAILABLE", "completeRetainedHistory": "UNAVAILABLE"},
		"effectiveServiceCapabilities": qc.Capabilities, "browserSession": "UNAVAILABLE", "userRoleMapping": "UNAVAILABLE",
		"memberPolicy": "BOTH_SOURCE_MEMBERS_IN_EFFECTIVE_APPROVED_SCOPE", "accountVisibility": "MASKED",
		"namespaces":          []string{"lmps.source.transaction.v1", "lmps.source.event.v1", "lmps.intake.receipt.v1", "lmps.source.preparation.v1", "lmps.activity.evaluation.v1"},
		"unexposedNamespaces": []string{"gateway.request", "gateway.decision", "investigation.case", "delivery.job", "portal.session", "member.signal.case", "typed.current.projection"},
		"unsupportedFacts":    unsupportedQueryFacts(), "fraudReadiness": SourceReadiness(), "whatsappTransport": "UNAVAILABLE", "realtimeResume": "UNAVAILABLE"}
}

func executeCoreQuery(ctx context.Context, c *Configuration) error {
	requestID, _ := leaseToken()
	base := CoreQueryResponse{Contract: CoreQueryContract, RequestID: requestID}
	role := os.Getenv("LMPS_OBSERVATION_QUERY_ROLE")
	if !loginPattern.MatchString(role) || role == c.Consumer || os.Getenv("LMPS_OBSERVATION_ADMIN_DATABASE_URL") != "" || os.Getenv("LMPS_OBSERVATION_DATABASE_URL") != "" {
		r, err := queryFailure(base, failure("CORE_QUERY_NOT_AUTHORIZED"))
		_ = json.NewEncoder(os.Stdout).Encode(r)
		return err
	}
	type input struct {
		data []byte
		err  error
	}
	read := make(chan input, 1)
	go func() { data, err := io.ReadAll(io.LimitReader(os.Stdin, 65537)); read <- input{data, err} }()
	inputContext, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	var data []byte
	var err error
	select {
	case value := <-read:
		data, err = value.data, value.err
	case <-inputContext.Done():
		err = inputContext.Err()
	}
	var request CoreQuery
	if err != nil || len(data) > 65536 || decodeClosed(data, &request, false) != nil {
		r, err := queryFailure(base, failure("CORE_QUERY_INVALID"))
		_ = json.NewEncoder(os.Stdout).Encode(r)
		return err
	}
	startup, stopStartup := context.WithTimeout(ctx, 6*time.Second)
	pool, err := openNamedPool(startup, c, false, "LMPS_OBSERVATION_QUERY_DATABASE_URL", role)
	stopStartup()
	if err != nil {
		r, safe := queryFailure(base, err)
		_ = json.NewEncoder(os.Stdout).Encode(r)
		return safe
	}
	defer pool.Close()
	response, err := QueryCore(ctx, pool, c, request)
	if json.NewEncoder(os.Stdout).Encode(response) != nil {
		return failure("CORE_QUERY_OUTPUT_UNAVAILABLE")
	}
	return err
}
