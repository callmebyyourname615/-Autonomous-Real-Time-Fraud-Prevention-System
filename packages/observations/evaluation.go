package observations

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const EvaluationContract = "lmps-durable-volume-evaluation-v1"

//go:embed evaluation.sql
var evaluationSQL string

func evaluationDigest() string {
	h := sha256.Sum256([]byte(evaluationSQL))
	return hex.EncodeToString(h[:])
}

func evaluationAdmin(ctx context.Context, pool *pgxpool.Pool, c *Configuration, action string) (string, error) {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return "", failure("EVALUATION_ADMIN_UNAVAILABLE")
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(ctx, "SET LOCAL lock_timeout='2s'; SET LOCAL statement_timeout='30s'"); err != nil {
		return "", failure("EVALUATION_ADMIN_UNAVAILABLE")
	}
	var locked bool
	if tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock(15705000)").Scan(&locked) != nil || !locked {
		return "", failure("EVALUATION_ADMIN_BUSY")
	}
	if err = verifyProcessingBase(ctx, tx, c); err != nil {
		return "", err
	}
	var valid bool
	if tx.QueryRow(ctx, `SELECT NOT EXISTS(SELECT FROM pg_default_acl d CROSS JOIN LATERAL aclexplode(d.defaclacl) a
 WHERE d.defaclrole=(SELECT proowner FROM pg_proc WHERE oid='fraud_ingest.accept_observation_v2(text,bigint,uuid,text,jsonb,jsonb,text)'::regprocedure)
 AND d.defaclobjtype='r' AND d.defaclnamespace IN(0,'fraud_ingest'::regnamespace)
 AND a.grantee IN(0,(SELECT oid FROM pg_roles WHERE rolname=$1)))`, c.Consumer).Scan(&valid) != nil || !valid {
		return "", failure("EVALUATION_SOURCE_DEFAULT_PRIVILEGES_UNSAFE")
	}
	if tx.QueryRow(ctx, `SELECT
 (SELECT count(*)=1 AND max(version)=1 AND min(sha256)=$1 FROM fraud_processing.schema_migrations)
 AND (SELECT count(*)=1 AND max(version)=1 AND min(sha256)=$2 FROM fraud_processing.normalization_migrations)
 AND (SELECT count(*)=1 AND max(version)=1 AND min(sha256)=$3 FROM fraud_processing.activity_migrations)
 AND EXISTS(SELECT FROM fraud_processing.activity_captures WHERE consumer=$4 AND configuration=$5)`,
		processingDigest(), normalizationRuntimeDigest(), activityDigest(), c.Consumer, c.id).Scan(&valid) != nil || !valid {
		return "", failure("EVALUATION_ACTIVITY_BASE_REQUIRED")
	}
	if tx.QueryRow(ctx, "SELECT true FROM fraud_ingest.principals WHERE login=$1 AND configuration=$2 AND enabled FOR SHARE", c.Consumer, c.id).Scan(&valid) != nil || !valid {
		return "", failure("EVALUATION_SCOPE_UNAVAILABLE")
	}
	var exists bool
	if tx.QueryRow(ctx, "SELECT to_regclass('fraud_processing.evaluation_migrations') IS NOT NULL").Scan(&exists) != nil {
		return "", failure("EVALUATION_SCHEMA_INSPECTION_FAILED")
	}
	if !exists && action == "migrate-evaluation" {
		if _, err = tx.Exec(ctx, evaluationSQL); err != nil {
			return "", failure("EVALUATION_MIGRATION_DDL_FAILED")
		}
		if _, err = tx.Exec(ctx, "INSERT INTO fraud_processing.evaluation_migrations(version,sha256) VALUES(1,$1)", evaluationDigest()); err != nil {
			return "", failure("EVALUATION_MIGRATION_LEDGER_FAILED")
		}
	} else if tx.QueryRow(ctx, "SELECT count(*)=1 AND max(version)=1 AND min(sha256)=$1 FROM fraud_processing.evaluation_migrations", evaluationDigest()).Scan(&valid) != nil || !valid {
		return "", failure("EVALUATION_MIGRATION_REQUIRED_OR_CHECKSUM_MISMATCH")
	}
	if tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_roles WHERE rolname=$1 AND rolcanlogin
 AND NOT(rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls))
 AND NOT EXISTS(SELECT FROM pg_roles WHERE rolname<>$1 AND pg_has_role($1,oid,'MEMBER'))
 AND NOT has_schema_privilege($1,'fraud_processing','CREATE')
 AND NOT EXISTS(SELECT FROM pg_class r JOIN pg_namespace n ON n.oid=r.relnamespace
  WHERE n.nspname='fraud_processing' AND r.relkind IN ('r','p')
   AND has_table_privilege($1,r.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE'))`, c.Consumer).Scan(&valid) != nil || !valid {
		return "", failure("EVALUATION_RESTRICTED_RUNTIME_REQUIRED")
	}
	var identifier string
	var selectedExpiry *time.Time
	if action == "recover-evaluation" {
		minute, e := time.Parse(time.RFC3339, os.Getenv("LMPS_EVALUATION_RECOVER_MINUTE"))
		reference := os.Getenv("LMPS_EVALUATION_RECOVERY_REF")
		if e != nil || minute.Second() != 0 || minute.Nanosecond() != 0 || !validText(reference, 256) || strings.TrimSpace(reference) == "" ||
			(c.Mode == "SYNTHETIC" && !strings.HasPrefix(reference, "SIM-")) {
			return "", failure("EVALUATION_RECOVERY_MINUTE_AND_REVIEW_REQUIRED")
		}
		if tx.QueryRow(ctx, "SELECT fraud_processing.recover_evaluation($1,$2,$3)::text", c.id, minute, reference).Scan(&identifier) != nil {
			return "", failure("EVALUATION_REVIEWED_RECOVERY_UNAVAILABLE")
		}
	}
	if action == "configure-evaluation" {
		var now time.Time
		if tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now) != nil {
			return "", failure("EVALUATION_DATABASE_CLOCK_UNAVAILABLE")
		}
		path, specified := os.LookupEnv("LMPS_OBSERVATION_ACTIVITY_RULES_FILE")
		policy, e := loadActivityRules(path, c, now)
		if e != nil {
			return "", e
		}
		var digest any
		if policy != nil {
			d := policy.document
			selectedExpiry = &d.ExpiresAt
			if _, err = tx.Exec(ctx, `INSERT INTO fraud_processing.evaluation_policies(consumer,configuration,digest,version,document,issued_at,expires_at)
 VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING`, c.Consumer, c.id, policy.digest, d.Version, policy.raw, d.IssuedAt, d.ExpiresAt); err != nil {
				return "", failure("EVALUATION_POLICY_REGISTRATION_FAILED")
			}
			var registered string
			if tx.QueryRow(ctx, "SELECT digest FROM fraud_processing.evaluation_policies WHERE consumer=$1 AND configuration=$2 AND version=$3", c.Consumer, c.id, d.Version).Scan(&registered) != nil || registered != policy.digest {
				return "", failure("EVALUATION_POLICY_VERSION_CONFLICT")
			}
			digest = policy.digest
		}
		var matches bool
		err = tx.QueryRow(ctx, `SELECT b.id::text,b.configuration=$2 AND(NOT $4::boolean OR b.policy_digest IS NOT DISTINCT FROM $3::text)
 FROM fraud_processing.evaluation_bindings b JOIN fraud_processing.evaluation_principals p ON p.binding=b.id WHERE p.consumer=$1 AND b.consumer=$1`,
			c.Consumer, c.id, digest, specified).Scan(&identifier, &matches)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return "", failure("EVALUATION_BINDING_UNAVAILABLE")
		}
		if !matches {
			if tx.QueryRow(ctx, `INSERT INTO fraud_processing.evaluation_bindings(consumer,configuration,policy_digest) VALUES($1,$2,$3) RETURNING id::text`, c.Consumer, c.id, digest).Scan(&identifier) != nil {
				return "", failure("EVALUATION_BINDING_WRITE_FAILED")
			}
			if _, err = tx.Exec(ctx, `INSERT INTO fraud_processing.evaluation_principals(consumer,binding) VALUES($1,$2::uuid)
 ON CONFLICT(consumer) DO UPDATE SET binding=EXCLUDED.binding`, c.Consumer, identifier); err != nil {
				return "", failure("EVALUATION_BINDING_WRITE_FAILED")
			}
		}
		if _, err = tx.Exec(ctx, `INSERT INTO fraud_processing.evaluation_cursors(consumer,configuration,last_minute)
 VALUES($1,$2,(date_trunc('minute',clock_timestamp() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC')-interval '1 minute') ON CONFLICT DO NOTHING`, c.Consumer, c.id); err != nil {
			return "", failure("EVALUATION_CURSOR_WRITE_FAILED")
		}
		if _, err = tx.Exec(ctx, `SELECT fraud_processing.ensure_evaluation_partitions(clock_timestamp());
 SELECT fraud_processing.ensure_evaluation_partitions(clock_timestamp()+interval '1 day')`); err != nil {
			return "", failure("EVALUATION_PARTITION_UNAVAILABLE")
		}
		for _, signature := range []string{"schedule_evaluation(text)", "claim_evaluation(text,uuid)", "complete_evaluation(text,timestamptz,uuid,text,jsonb)",
			"retry_evaluation(text,timestamptz,uuid,text)", "heartbeat_evaluation(text,uuid,text,integer,integer)", "evaluation_status(text)", "inspect_evaluations(text)"} {
			if _, err = tx.Exec(ctx, "GRANT EXECUTE ON FUNCTION fraud_processing."+signature+" TO "+pgx.Identifier{c.Consumer}.Sanitize()); err != nil {
				return "", failure("EVALUATION_RUNTIME_GRANT_FAILED")
			}
		}
	}
	if tx.QueryRow(ctx, `SELECT expires_at>clock_timestamp() AND($2::timestamptz IS NULL OR $2>clock_timestamp())
 FROM fraud_ingest.configurations WHERE id=$1`, c.id, selectedExpiry).Scan(&valid) != nil || !valid {
		return "", failure("EVALUATION_SCOPE_OR_SELECTED_POLICY_EXPIRED")
	}
	if tx.Commit(ctx) != nil {
		return "", failure("EVALUATION_ADMIN_COMMIT_UNCERTAIN_CHECK_LEDGER")
	}
	return identifier, nil
}

type EvaluationStatus struct {
	Contract          string         `json:"evaluationContract"`
	Ready             bool           `json:"evaluatorReady"`
	SchemaSHA256      string         `json:"schemaSha256"`
	VersionSupported  bool           `json:"schemaVersionSupported"`
	Guards            bool           `json:"evaluationGuardsEnabled"`
	Binding           *string        `json:"bindingId"`
	RuleSetState      string         `json:"ruleSetState"`
	RuleVersion       *string        `json:"ruleVersion"`
	PolicyExpiresAt   *time.Time     `json:"policyExpiresAt"`
	RulesConfigured   bool           `json:"ruleExecutionConfigured"`
	LastScheduled     *time.Time     `json:"lastScheduledMinute"`
	LastCompleted     *time.Time     `json:"lastCompletedMinute"`
	OpenSample        map[string]int `json:"openJobSample"`
	OpenSampleLimit   int            `json:"openJobSampleLimit"`
	OpenSampleLimited bool           `json:"openJobSampleTruncated"`
	Activity          ActivityStatus `json:"activity"`
}

func evaluationStatus(ctx context.Context, pool *pgxpool.Pool, c *Configuration) (EvaluationStatus, error) {
	var s EvaluationStatus
	var raw []byte
	if pool.QueryRow(ctx, "SELECT fraud_processing.evaluation_status($1)", c.id).Scan(&raw) != nil || json.Unmarshal(raw, &s) != nil {
		return s, failure("EVALUATION_STORAGE_OR_SCOPE_UNAVAILABLE")
	}
	return s, validateEvaluationStatus(s)
}

func validateEvaluationStatus(s EvaluationStatus) error {
	if s.Contract != EvaluationContract || s.SchemaSHA256 != evaluationDigest() || !s.VersionSupported || !s.Guards {
		return failure("EVALUATION_STORAGE_WITNESS_MISMATCH")
	}
	return validateActivityStatus(s.Activity)
}

func evaluateOne(ctx context.Context, pool *pgxpool.Pool, c *Configuration) (bool, bool, error) {
	if _, err := evaluationStatus(ctx, pool, c); err != nil {
		return false, false, err
	}
	var scheduled bool
	if pool.QueryRow(ctx, "SELECT fraud_processing.schedule_evaluation($1)", c.id).Scan(&scheduled) != nil {
		return false, false, failure("EVALUATION_SCHEDULER_UNAVAILABLE")
	}
	token, err := leaseToken()
	if err != nil {
		return false, false, err
	}
	var minute time.Time
	var raw []byte
	var digest string
	var document *string
	err = pool.QueryRow(ctx, "SELECT minute_end,input,input_digest,document FROM fraud_processing.claim_evaluation($1,$2::uuid)", c.id, token).Scan(&minute, &raw, &digest, &document)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, false, nil
	}
	if err != nil {
		return false, false, failure("EVALUATION_CLAIM_UNAVAILABLE")
	}
	code := "EVALUATION_INPUT_INVALID"
	var batch ActivityReport
	h := sha256.Sum256(raw)
	err = json.Unmarshal(raw, &batch)
	if err == nil && (hex.EncodeToString(h[:]) != digest || batch.Configuration != c.id || !batch.SnapshotAt.UTC().Truncate(time.Minute).Equal(minute)) {
		err = failure(code)
	}
	var policy *ActivityRules
	if err == nil && document != nil {
		code = "EVALUATION_POLICY_INVALID"
		policy, err = ParseActivityRules([]byte(*document), c.Mode, c.id, c.Members, batch.SnapshotAt)
	}
	var evaluation ActivityRuleEvaluation
	if err == nil {
		code = "EVALUATION_INPUT_INVALID"
		evaluation, err = EvaluateActivityRules(batch, policy)
	}
	if err == nil {
		var encoded []byte
		encoded, err = json.Marshal(evaluation)
		if err == nil {
			var committed bool
			err = pool.QueryRow(ctx, "SELECT fraud_processing.complete_evaluation($1,$2,$3::uuid,$4,$5::jsonb)", c.id, minute, token, digest, string(encoded)).Scan(&committed)
			if err == nil {
				if !committed {
					return false, false, failure("EVALUATION_LEASE_OR_POLICY_CHANGED")
				}
				return true, false, nil
			}
		}
		code = "EVALUATION_STORAGE_UNAVAILABLE"
	}
	cleanup, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
	defer cancel()
	var released bool
	if pool.QueryRow(cleanup, "SELECT fraud_processing.retry_evaluation($1,$2,$3::uuid,$4)", c.id, minute, token, code).Scan(&released) != nil {
		return false, false, failure("EVALUATION_RETRY_UNAVAILABLE")
	}
	if !released {
		return false, false, failure("EVALUATION_COMMIT_OR_LEASE_UNCERTAIN")
	}
	return true, true, nil
}
