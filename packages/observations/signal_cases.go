package observations

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const SignalCasesContract = "lmps-member-signal-cases-v1"

//go:embed signal_cases.sql
var signalCasesSQL string

var caseUUID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func textDigest(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

func completionBodyDigest(s string) string {
	_, s, ok := strings.Cut(s, "CREATE FUNCTION fraud_processing.complete_evaluation(")
	if !ok {
		return ""
	}
	_, s, ok = strings.Cut(s, "AS $$")
	if !ok {
		return ""
	}
	s, _, ok = strings.Cut(s, "$$;")
	if !ok {
		return ""
	}
	return textDigest(s)
}

func signalCaseAdmin(ctx context.Context, pool *pgxpool.Pool, c *Configuration, migrate bool) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return failure("SIGNAL_CASE_ADMIN_UNAVAILABLE")
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(ctx, "SET LOCAL lock_timeout='2s'; SET LOCAL statement_timeout='30s'"); err != nil {
		return failure("SIGNAL_CASE_ADMIN_UNAVAILABLE")
	}
	var valid bool
	if tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock(15706000)").Scan(&valid) != nil || !valid {
		return failure("SIGNAL_CASE_ADMIN_BUSY")
	}
	if err = verifyProcessingBase(ctx, tx, c); err != nil {
		return err
	}
	if tx.QueryRow(ctx, `SELECT
 (SELECT count(*)=1 AND max(version)=1 AND min(sha256)=$1 FROM fraud_processing.schema_migrations)
 AND (SELECT count(*)=1 AND max(version)=1 AND min(sha256)=$2 FROM fraud_processing.normalization_migrations)
 AND (SELECT count(*)=1 AND max(version)=1 AND min(sha256)=$3 FROM fraud_processing.activity_migrations)
 AND (SELECT count(*)=1 AND max(version)=1 AND min(sha256)=$4 FROM fraud_processing.evaluation_migrations)
 AND EXISTS(SELECT FROM fraud_processing.activity_captures WHERE consumer=$5 AND configuration=$6)`,
		processingDigest(), normalizationRuntimeDigest(), activityDigest(), evaluationDigest(), c.Consumer, c.id).Scan(&valid) != nil || !valid {
		return failure("SIGNAL_CASE_EVALUATION_BASE_REQUIRED")
	}
	if tx.QueryRow(ctx, `SELECT true FROM fraud_ingest.principals WHERE login=$1 AND configuration=$2 AND enabled FOR SHARE`, c.Consumer, c.id).Scan(&valid) != nil || !valid {
		return failure("SIGNAL_CASE_CURRENT_SCOPE_REQUIRED")
	}
	if tx.QueryRow(ctx, "SELECT count(*)=1 AND bool_and(login=$1) FROM fraud_ingest.principals WHERE enabled", c.Consumer).Scan(&valid) != nil || !valid {
		return failure("SIGNAL_CASE_SHARED_CONSUMER_ROLLOUT_REVIEW_REQUIRED")
	}
	var exists bool
	if tx.QueryRow(ctx, "SELECT to_regclass('fraud_processing.signal_case_migrations') IS NOT NULL").Scan(&exists) != nil {
		return failure("SIGNAL_CASE_SCHEMA_INSPECTION_FAILED")
	}
	if !exists {
		if !migrate {
			return failure("SIGNAL_CASE_MIGRATION_REQUIRED")
		}
		if tx.QueryRow(ctx, `SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex')=$1 AND prosecdef
 AND to_regprocedure('fraud_processing._signal_complete_evaluation_base(text,timestamptz,uuid,text,jsonb)') IS NULL
 FROM pg_proc WHERE oid='fraud_processing.complete_evaluation(text,timestamptz,uuid,text,jsonb)'::regprocedure`, completionBodyDigest(evaluationSQL)).Scan(&valid) != nil || !valid {
			return failure("SIGNAL_CASE_ORIGINAL_COMPLETION_MISMATCH")
		}
		if _, err = tx.Exec(ctx, signalCasesSQL); err != nil {
			return failure("SIGNAL_CASE_MIGRATION_DDL_FAILED")
		}
		if _, err = tx.Exec(ctx, `INSERT INTO fraud_processing.signal_case_migrations(version,sha256,base_body_sha256,wrapper_body_sha256)
 VALUES(1,$1,$2,$3)`, textDigest(signalCasesSQL), completionBodyDigest(evaluationSQL), completionBodyDigest(signalCasesSQL)); err != nil {
			return failure("SIGNAL_CASE_LEDGER_WRITE_FAILED")
		}
	}
	if tx.QueryRow(ctx, `SELECT count(*)=1 AND max(version)=1 AND min(sha256)=$1
 AND min(base_body_sha256)=$2 AND min(wrapper_body_sha256)=$3 FROM fraud_processing.signal_case_migrations`, textDigest(signalCasesSQL), completionBodyDigest(evaluationSQL), completionBodyDigest(signalCasesSQL)).Scan(&valid) != nil || !valid {
		return failure("SIGNAL_CASE_MIGRATION_WITNESS_MISMATCH")
	}
	// Renaming retains ACLs and cached callers; remove every non-owner path to the unwrapped implementation.
	rows, err := tx.Query(ctx, `SELECT a.grantee,r.rolname FROM pg_proc p
 CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) a
 LEFT JOIN pg_roles r ON r.oid=a.grantee
 WHERE p.oid='fraud_processing._signal_complete_evaluation_base(text,timestamptz,uuid,text,jsonb)'::regprocedure AND a.grantee<>p.proowner`)
	if err != nil {
		return failure("SIGNAL_CASE_BASE_PRIVILEGES_UNAVAILABLE")
	}
	var principals []string
	for rows.Next() {
		var id uint32
		var name *string
		if rows.Scan(&id, &name) != nil {
			rows.Close()
			return failure("SIGNAL_CASE_BASE_PRIVILEGES_UNAVAILABLE")
		}
		principal := "PUBLIC"
		if id != 0 {
			if name == nil {
				rows.Close()
				return failure("SIGNAL_CASE_BASE_PRIVILEGES_UNAVAILABLE")
			}
			principal = pgx.Identifier{*name}.Sanitize()
		}
		principals = append(principals, principal)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return failure("SIGNAL_CASE_BASE_PRIVILEGES_UNAVAILABLE")
	}
	for _, principal := range principals {
		if _, err = tx.Exec(ctx, "REVOKE ALL ON FUNCTION fraud_processing._signal_complete_evaluation_base(text,timestamptz,uuid,text,jsonb) FROM "+principal); err != nil {
			return failure("SIGNAL_CASE_BASE_PRIVILEGES_REVOKE_FAILED")
		}
	}
	if _, err = tx.Exec(ctx, `INSERT INTO fraud_processing.signal_case_captures(consumer,configuration) VALUES($1,$2) ON CONFLICT DO NOTHING`, c.Consumer, c.id); err != nil {
		return failure("SIGNAL_CASE_CAPTURE_ACTIVATION_FAILED")
	}
	for _, signature := range []string{"complete_evaluation(text,timestamptz,uuid,text,jsonb)", "signal_case_status(text)"} {
		if _, err = tx.Exec(ctx, "GRANT EXECUTE ON FUNCTION fraud_processing."+signature+" TO "+pgx.Identifier{c.Consumer}.Sanitize()); err != nil {
			return failure("SIGNAL_CASE_RUNTIME_GRANT_FAILED")
		}
	}
	if tx.QueryRow(ctx, `SELECT fraud_processing.signal_case_guards() AND NOT EXISTS(
 SELECT FROM pg_class t JOIN pg_namespace n ON n.oid=t.relnamespace WHERE n.nspname='fraud_processing' AND t.relkind IN('r','p')
 AND has_table_privilege($1,t.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE'))
 AND NOT has_function_privilege($1,'fraud_processing._signal_complete_evaluation_base(text,timestamptz,uuid,text,jsonb)','EXECUTE')
 AND (SELECT expires_at>clock_timestamp() FROM fraud_ingest.configurations WHERE id=$2)`, c.Consumer, c.id).Scan(&valid) != nil || !valid {
		return failure("SIGNAL_CASE_GUARD_PRIVILEGE_OR_SCOPE_INVALID")
	}
	if tx.Commit(ctx) != nil {
		return failure("SIGNAL_CASE_ADMIN_COMMIT_UNCERTAIN_CHECK_LEDGER")
	}
	return nil
}

type signalCaseStatus struct {
	Contract       string           `json:"signalCasesContract"`
	SchemaSHA256   string           `json:"schemaSha256"`
	Supported      bool             `json:"schemaVersionSupported"`
	Guards         bool             `json:"guardsEnabled"`
	CaptureStarted *time.Time       `json:"captureStartedAt"`
	BaseDenied     bool             `json:"privateBaseDenied"`
	Coverage       string           `json:"coverage"`
	Evaluation     EvaluationStatus `json:"evaluation"`
}

func checkSignalCases(ctx context.Context, pool *pgxpool.Pool, c *Configuration) (signalCaseStatus, error) {
	var s signalCaseStatus
	var raw []byte
	if pool.QueryRow(ctx, "SELECT fraud_processing.signal_case_status($1)", c.id).Scan(&raw) != nil || json.Unmarshal(raw, &s) != nil {
		return s, failure("SIGNAL_CASE_STORAGE_OR_SCOPE_UNAVAILABLE")
	}
	if s.Contract != SignalCasesContract || s.SchemaSHA256 != textDigest(signalCasesSQL) || !s.Supported || !s.Guards || !s.BaseDenied || s.CaptureStarted == nil || s.Coverage != "NEW_RESULTS_AFTER_CASE_CAPTURE" {
		return s, failure("SIGNAL_CASE_STORAGE_WITNESS_MISMATCH")
	}
	if err := validateEvaluationStatus(s.Evaluation); err != nil {
		return s, err
	}
	if !s.Evaluation.Ready {
		return s, failure("SIGNAL_CASE_EVALUATOR_NOT_READY")
	}
	return s, nil
}

func signalCaseOperation(ctx context.Context, pool *pgxpool.Pool, c *Configuration, action string) (any, error) {
	var supported bool
	if pool.QueryRow(ctx, `SELECT count(*)=1 AND max(version)=1 AND min(sha256)=$1
 AND min(base_body_sha256)=$2 AND min(wrapper_body_sha256)=$3 FROM fraud_processing.signal_case_migrations`,
		textDigest(signalCasesSQL), completionBodyDigest(evaluationSQL), completionBodyDigest(signalCasesSQL)).Scan(&supported) != nil || !supported {
		return nil, failure("SIGNAL_CASE_MIGRATION_WITNESS_MISMATCH")
	}
	id := os.Getenv("LMPS_SIGNAL_CASE_ID")
	if action != "list-signal-cases" && !caseUUID.MatchString(id) {
		return nil, failure("SIGNAL_CASE_UUID_REQUIRED")
	}
	var data []byte
	if action == "list-signal-cases" {
		state := os.Getenv("LMPS_SIGNAL_CASE_STATE")
		if state == "" {
			state = "OPEN"
		}
		if state != "ALL" && state != "OPEN" && state != "ACKNOWLEDGED" && state != "RESOLVED" {
			return nil, failure("INVALID_SIGNAL_CASE_STATE")
		}
		var after, cursor any
		timestamp, nextID := os.Getenv("LMPS_SIGNAL_AFTER_CREATED_AT"), os.Getenv("LMPS_SIGNAL_AFTER_ID")
		if timestamp != "" || nextID != "" {
			t, err := time.Parse(time.RFC3339Nano, timestamp)
			if err != nil || !caseUUID.MatchString(nextID) {
				return nil, failure("INVALID_SIGNAL_CASE_CURSOR")
			}
			after, cursor = t, nextID
		}
		if pool.QueryRow(ctx, "SELECT fraud_processing.list_signal_cases($1,$2,$3::timestamptz,$4::uuid)", c.id, state, after, cursor).Scan(&data) != nil {
			return nil, failure("SIGNAL_CASE_LIST_UNAVAILABLE")
		}
		var rows []map[string]any
		if json.Unmarshal(data, &rows) != nil || len(rows) > 51 {
			return nil, failure("SIGNAL_CASE_LIST_INVALID")
		}
		more := len(rows) > 50
		if more {
			rows = rows[:50]
		}
		var next any
		if more {
			next = map[string]any{"createdAt": rows[49]["created_at"], "id": rows[49]["id"]}
		}
		if err := signalCaseReadScope(ctx, pool, c); err != nil {
			return nil, err
		}
		return map[string]any{"cases": rows, "limit": 50, "hasMore": more, "nextCursor": next}, nil
	}
	if action == "inspect-signal-case" {
		if pool.QueryRow(ctx, "SELECT fraud_processing.inspect_signal_case($1,$2::uuid)", c.id, id).Scan(&data) != nil {
			return nil, failure("SIGNAL_CASE_INSPECTION_UNAVAILABLE")
		}
		if err := signalCaseReadScope(ctx, pool, c); err != nil {
			return nil, err
		}
	} else {
		op, ref := os.Getenv("LMPS_SIGNAL_OPERATION_ID"), os.Getenv("LMPS_SIGNAL_REVIEW_REF")
		revision, err := strconv.Atoi(os.Getenv("LMPS_SIGNAL_EXPECTED_REVISION"))
		if !caseUUID.MatchString(op) || err != nil || revision < 1 || revision > 2 || !validText(ref, 256) || strings.TrimSpace(ref) == "" {
			return nil, failure("SIGNAL_CASE_OPERATION_REVISION_REFERENCE_REQUIRED")
		}
		command := "ACKNOWLEDGE"
		if action == "resolve-signal-case" {
			command = "RESOLVE"
		}
		if err = pool.QueryRow(ctx, "SELECT fraud_processing.change_signal_case($1,$2::uuid,$3,$4::uuid,$5,$6)", c.id, id, revision, op, command, ref).Scan(&data); err != nil {
			var databaseError *pgconn.PgError
			if errors.As(err, &databaseError) {
				switch databaseError.Message {
				case "SIGNAL_CASE_VERSION_CONFLICT", "INVALID_SIGNAL_CASE_TRANSITION", "SIGNAL_CASE_OPERATION_CONFLICT",
					"SIGNAL_CASE_NOT_FOUND", "SIGNAL_CASE_OWNER_REQUIRED", "SIGNAL_CASE_SCOPE_CHANGED", "SIGNAL_CASE_SCOPE_EXPIRED":
					return nil, failure(databaseError.Message)
				}
			}
			return nil, failure("SIGNAL_CASE_CHANGE_COMMIT_UNCERTAIN_INSPECT_OPERATION")
		}
	}
	return json.RawMessage(data), nil
}

func signalCaseReadScope(ctx context.Context, pool *pgxpool.Pool, c *Configuration) error {
	var valid bool
	if pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM fraud_ingest.principals p JOIN fraud_ingest.configurations c ON c.id=p.configuration
 WHERE p.login=$1 AND c.consumer=p.login AND c.id=$2 AND p.enabled AND c.expires_at>clock_timestamp())`, c.Consumer, c.id).Scan(&valid) != nil || !valid {
		return failure("SIGNAL_CASE_SCOPE_CHANGED_OR_EXPIRED")
	}
	return nil
}
