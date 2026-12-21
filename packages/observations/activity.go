package observations

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const ActivityContract = "lmps-member-activity-v1"

//go:embed activity.sql
var activitySQL string

func activityDigest() string {
	h := sha256.Sum256([]byte(activitySQL))
	return hex.EncodeToString(h[:])
}

func activityAdmin(ctx context.Context, pool *pgxpool.Pool, c *Configuration, configureOnly bool) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return failure("ACTIVITY_ADMIN_UNAVAILABLE")
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(ctx, "SET LOCAL lock_timeout='2s'; SET LOCAL statement_timeout='30s'"); err != nil {
		return failure("ACTIVITY_ADMIN_UNAVAILABLE")
	}
	var locked bool
	if tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock(15704000)").Scan(&locked) != nil || !locked {
		return failure("ACTIVITY_ADMIN_BUSY")
	}
	if err = verifyProcessingBase(ctx, tx, c); err != nil {
		return err
	}
	var valid bool
	if tx.QueryRow(ctx, `SELECT
 (SELECT count(*)=1 AND min(sha256)=$1 FROM fraud_processing.schema_migrations WHERE version=1)
 AND (SELECT count(*)=1 AND min(sha256)=$2 FROM fraud_processing.normalization_migrations WHERE version=1)
 AND NOT EXISTS(SELECT FROM fraud_processing.schema_migrations WHERE version<>1)
 AND NOT EXISTS(SELECT FROM fraud_processing.normalization_migrations WHERE version<>1)`, processingDigest(), normalizationRuntimeDigest()).Scan(&valid) != nil || !valid {
		return failure("ACTIVITY_NORMALIZATION_MIGRATION_REQUIRED")
	}
	if tx.QueryRow(ctx, "SELECT true FROM fraud_ingest.principals WHERE login=$1 AND configuration=$2 AND enabled FOR SHARE", c.Consumer, c.id).Scan(&valid) != nil || !valid {
		return failure("ACTIVITY_SCOPE_UNAVAILABLE")
	}
	var exists bool
	if tx.QueryRow(ctx, "SELECT to_regclass('fraud_processing.activity_migrations') IS NOT NULL").Scan(&exists) != nil {
		return failure("ACTIVITY_SCHEMA_INSPECTION_FAILED")
	}
	if !exists && !configureOnly {
		if _, err = tx.Exec(ctx, activitySQL); err != nil {
			return failure("ACTIVITY_MIGRATION_DDL_FAILED")
		}
		if _, err = tx.Exec(ctx, "INSERT INTO fraud_processing.activity_migrations(version,sha256) VALUES(1,$1)", activityDigest()); err != nil {
			return failure("ACTIVITY_MIGRATION_LEDGER_FAILED")
		}
	} else {
		if tx.QueryRow(ctx, "SELECT count(*)=1 AND max(version)=1 AND min(sha256)=$1 FROM fraud_processing.activity_migrations", activityDigest()).Scan(&valid) != nil || !valid {
			return failure("ACTIVITY_MIGRATION_REQUIRED_OR_CHECKSUM_MISMATCH")
		}
	}
	if tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_roles WHERE rolname=$1 AND rolcanlogin
 AND NOT(rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls))
 AND NOT EXISTS(SELECT FROM pg_roles WHERE rolname<>$1 AND pg_has_role($1,oid,'MEMBER'))
 AND NOT has_schema_privilege($1,'fraud_processing','CREATE')
 AND NOT EXISTS(SELECT FROM pg_class r JOIN pg_namespace n ON n.oid=r.relnamespace
  WHERE n.nspname='fraud_processing' AND r.relkind IN ('r','p')
   AND has_table_privilege($1,r.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE'))`, c.Consumer).Scan(&valid) != nil || !valid {
		return failure("ACTIVITY_RESTRICTED_RUNTIME_REQUIRED")
	}
	if configureOnly {
		if _, err = tx.Exec(ctx, `INSERT INTO fraud_processing.activity_captures(consumer,configuration) VALUES($1,$2) ON CONFLICT DO NOTHING`, c.Consumer, c.id); err != nil {
			return failure("ACTIVITY_CAPTURE_ACTIVATION_FAILED")
		}
		if _, err = tx.Exec(ctx, `SELECT fraud_processing.ensure_activity_partition(clock_timestamp());
 SELECT fraud_processing.ensure_activity_partition(clock_timestamp()+interval '1 day')`); err != nil {
			return failure("ACTIVITY_PARTITION_UNAVAILABLE")
		}
		for _, signature := range []string{"activity_status(text)", "inspect_activity(text)"} {
			if _, err = tx.Exec(ctx, "GRANT EXECUTE ON FUNCTION fraud_processing."+signature+" TO "+pgx.Identifier{c.Consumer}.Sanitize()); err != nil {
				return failure("ACTIVITY_RUNTIME_GRANT_FAILED")
			}
		}
	}
	if !c.ExpiresAt.After(time.Now()) {
		return failure("ACTIVITY_SCOPE_EXPIRED")
	}
	if tx.Commit(ctx) != nil {
		return failure("ACTIVITY_ADMIN_COMMIT_UNCERTAIN_CHECK_LEDGER")
	}
	return nil
}

type ActivityStatus struct {
	Ready            bool                `json:"activityReady"`
	Contract         string              `json:"activityContract"`
	SchemaSHA256     string              `json:"schemaSha256"`
	VersionSupported bool                `json:"schemaVersionSupported"`
	Guards           bool                `json:"activityGuardsEnabled"`
	CaptureStartedAt *time.Time          `json:"captureStartedAt"`
	CountBasis       string              `json:"countBasis"`
	TimeBasis        string              `json:"timeBasis"`
	Coverage         string              `json:"coverage"`
	Normalization    NormalizationStatus `json:"normalization"`
}

type MemberActivity struct {
	Member   string `json:"member"`
	Outgoing string `json:"outgoingSourceRecords"`
	Incoming string `json:"incomingSourceRecords"`
}

type ActivityWindow struct {
	Minutes             int              `json:"minutes"`
	StartUTC            time.Time        `json:"startUtc"`
	EndUTC              time.Time        `json:"endUtc"`
	CaptureCoversWindow bool             `json:"captureCoversWindow"`
	SourceRecords       string           `json:"sourceRecords"`
	Members             []MemberActivity `json:"members"`
}

type ActivityReport struct {
	Configuration string           `json:"configuration"`
	SnapshotAt    time.Time        `json:"snapshotAt"`
	Runtime       ActivityStatus   `json:"runtime"`
	WindowBasis   string           `json:"windowBasis"`
	Windows       []ActivityWindow `json:"windows,omitempty"`
}

func readActivity(ctx context.Context, pool *pgxpool.Pool, c *Configuration, inspect bool) (ActivityReport, error) {
	var r ActivityReport
	var data []byte
	query := "SELECT jsonb_build_object('runtime',fraud_processing.activity_status($1),'windowBasis','COMPLETED_UTC_MINUTES')"
	if inspect {
		query = "SELECT fraud_processing.inspect_activity($1)"
	}
	query = "SELECT report || jsonb_build_object('configuration',$1::text,'snapshotAt',statement_timestamp()) FROM (" + query + ") AS s(report)"
	if pool.QueryRow(ctx, query, c.id).Scan(&data) != nil || json.Unmarshal(data, &r) != nil {
		return ActivityReport{}, failure("ACTIVITY_STORAGE_OR_SCOPE_UNAVAILABLE")
	}
	if err := validateActivityStatus(r.Runtime); err != nil {
		return ActivityReport{}, err
	}
	return r, nil
}

func validateActivityStatus(s ActivityStatus) error {
	if s.Contract != ActivityContract || s.SchemaSHA256 != activityDigest() || !s.VersionSupported || !s.Guards ||
		s.CountBasis != "DISTINCT_DATABASE_SOURCE_KEY" || s.TimeBasis != "FIRST_PREPARATION_UTC" || s.Coverage != "NEW_SOURCE_KEYS_AFTER_CAPTURE" {
		return failure("ACTIVITY_STORAGE_WITNESS_MISMATCH")
	}
	return validateNormalizationStatus(s.Normalization)
}
