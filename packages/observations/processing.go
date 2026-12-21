package observations

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const ProcessingContract = "lmps-source-preparation-v1"

//go:embed processing.sql
var processingSQL string

func processingDigest() string {
	h := sha256.Sum256([]byte(processingSQL))
	return hex.EncodeToString(h[:])
}

func verifyProcessingBase(ctx context.Context, tx pgx.Tx, c *Configuration) error {
	if err := verifyInspectionScope(ctx, tx, c); err != nil {
		return err
	}
	var valid bool
	err := tx.QueryRow(ctx, `SELECT (SELECT sha256 FROM fraud_ingest.schema_migrations WHERE version=2)=$1
 AND NOT EXISTS(SELECT FROM fraud_ingest.schema_migrations WHERE version NOT IN (1,2))`, typedSchemaDigest()).Scan(&valid)
	if err != nil || !valid {
		return failure("PROCESSING_TYPED_MIGRATION_REQUIRED")
	}
	return nil
}

func processingAdmin(ctx context.Context, pool *pgxpool.Pool, c *Configuration, configureOnly bool) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return failure("PROCESSING_ADMIN_UNAVAILABLE")
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(ctx, "SET LOCAL lock_timeout='2s'; SET LOCAL statement_timeout='30s'"); err != nil {
		return failure("PROCESSING_ADMIN_UNAVAILABLE")
	}
	var locked bool
	if tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock(15702000)").Scan(&locked) != nil || !locked {
		return failure("PROCESSING_ADMIN_BUSY")
	}
	if err = verifyProcessingBase(ctx, tx, c); err != nil {
		return err
	}
	var exists bool
	if tx.QueryRow(ctx, "SELECT to_regnamespace('fraud_processing') IS NOT NULL").Scan(&exists) != nil {
		return failure("PROCESSING_SCHEMA_INSPECTION_FAILED")
	}
	if !exists && !configureOnly {
		if _, err = tx.Exec(ctx, processingSQL); err != nil {
			return failure("PROCESSING_MIGRATION_DDL_FAILED")
		}
		if _, err = tx.Exec(ctx, "INSERT INTO fraud_processing.schema_migrations(version,sha256) VALUES(1,$1)", processingDigest()); err != nil {
			return failure("PROCESSING_MIGRATION_LEDGER_FAILED")
		}
	} else {
		var digest string
		var supported bool
		if tx.QueryRow(ctx, `SELECT sha256,(SELECT count(*)=1 FROM fraud_processing.schema_migrations)
 FROM fraud_processing.schema_migrations WHERE version=1`).Scan(&digest, &supported) != nil || !supported || digest != processingDigest() {
			return failure("PROCESSING_MIGRATION_REQUIRED_OR_CHECKSUM_MISMATCH")
		}
	}
	if configureOnly {
		var permitted bool
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_roles WHERE rolname=$1 AND rolcanlogin
 AND NOT(rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls))
 AND NOT EXISTS(SELECT FROM pg_roles WHERE rolname<>$1 AND pg_has_role($1,oid,'MEMBER'))
 AND NOT has_schema_privilege($1,'fraud_processing','CREATE')
 AND NOT EXISTS(SELECT FROM pg_class r JOIN pg_namespace n ON n.oid=r.relnamespace
  WHERE n.nspname='fraud_processing' AND r.relkind IN ('r','p')
   AND has_table_privilege($1,r.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE'))`, c.Consumer).Scan(&permitted)
		if err != nil || !permitted {
			return failure("SEPARATE_RESTRICTED_PROCESSING_LOGIN_REQUIRED")
		}
		login := pgx.Identifier{c.Consumer}.Sanitize()
		if _, err = tx.Exec(ctx, "GRANT USAGE ON SCHEMA fraud_processing TO "+login); err != nil {
			return failure("PROCESSING_RUNTIME_GRANTS_FAILED")
		}
		for _, signature := range []string{"claim_job(text,uuid)", "complete_job(text,timestamptz,bigint,uuid,text)",
			"retry_job(text,timestamptz,bigint,uuid,text)", "heartbeat(text,uuid,text,integer,integer)", "status(text)"} {
			if _, err = tx.Exec(ctx, "GRANT EXECUTE ON FUNCTION fraud_processing."+signature+" TO "+login); err != nil {
				return failure("PROCESSING_RUNTIME_GRANTS_FAILED")
			}
		}
	}
	if tx.Commit(ctx) != nil {
		return failure("PROCESSING_ADMIN_COMMIT_UNCERTAIN_CHECK_LEDGER")
	}
	return nil
}

type ProcessingStatus struct {
	Ready             bool           `json:"processingReady"`
	Contract          string         `json:"processorContract"`
	SchemaSHA256      string         `json:"schemaSha256"`
	VersionSupported  bool           `json:"schemaVersionSupported"`
	CaptureInstalled  time.Time      `json:"captureInstalledAt"`
	Guards            bool           `json:"captureGuardsEnabled"`
	Intake            Status         `json:"intake"`
	OpenSample        map[string]int `json:"openJobSample"`
	OpenSampleLimit   int            `json:"openJobSampleLimit"`
	OpenSampleLimited bool           `json:"openJobSampleTruncated"`
	Coverage          string         `json:"coverage"`
}

func processingStatus(ctx context.Context, pool *pgxpool.Pool, c *Configuration) (ProcessingStatus, error) {
	var s ProcessingStatus
	var data []byte
	if pool.QueryRow(ctx, "SELECT fraud_processing.status($1)", c.id).Scan(&data) != nil || json.Unmarshal(data, &s) != nil {
		return s, failure("PROCESSING_STORAGE_OR_SCOPE_UNAVAILABLE")
	}
	i := s.Intake
	if s.Contract != ProcessingContract || s.SchemaSHA256 != processingDigest() || !s.VersionSupported || !s.Guards ||
		i.SchemaSHA256 != schemaDigest() || i.ProducerSHA256 != producerDigest || !i.SourceGuards ||
		i.IdentityVersion != 2 || i.IdentityContract != IdentityContract || i.IdentitySchemaSHA256 != typedSchemaDigest() || !i.IdentityGuards {
		return s, failure("PROCESSING_STORAGE_WITNESS_MISMATCH")
	}
	return s, nil
}

func processOne(ctx context.Context, pool *pgxpool.Pool, c *Configuration) (bool, bool, error) {
	token, err := leaseToken()
	if err != nil {
		return false, false, err
	}
	var e claimed
	var sender, receiver, qr string
	err = pool.QueryRow(ctx, `SELECT observed_at,event_id,source_id,source_txtime,payload,source_digest,sender_kind,receiver_kind,qr_structure
 FROM fraud_processing.claim_job($1,$2::uuid)`, c.id, token).Scan(&e.ObservedAt, &e.EventID, &e.SourceID, &e.TxTime,
		&e.Payload, &e.SourceDigest, &sender, &receiver, &qr)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, false, nil
	}
	if err != nil {
		return false, false, failure("PROCESSING_CLAIM_UNAVAILABLE")
	}
	p, err := DecodeTyped(e.Payload, e.SourceID, e.TxTime, c.Mode == "SYNTHETIC")
	a := AssessIdentifiers(p)
	code := "INVALID_PROCESSING_OBSERVATION"
	if err == nil && a.SenderKind == sender && a.ReceiverKind == receiver && a.QRStructure == qr {
		var completed bool
		err = pool.QueryRow(ctx, "SELECT fraud_processing.complete_job($1,$2,$3,$4::uuid,$5)", c.id, e.ObservedAt, e.EventID, token, e.SourceDigest).Scan(&completed)
		if err == nil {
			if !completed {
				return false, false, failure("PROCESSING_LEASE_LOST")
			}
			return true, false, nil
		}
		code = "PROCESSING_STORAGE_UNAVAILABLE"
	}
	cleanup, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
	defer cancel()
	var released bool
	if pool.QueryRow(cleanup, "SELECT fraud_processing.retry_job($1,$2,$3,$4::uuid,$5)", c.id, e.ObservedAt, e.EventID, token, code).Scan(&released) != nil {
		return false, false, failure("PROCESSING_RETRY_UNAVAILABLE")
	}
	if !released {
		return false, false, failure("PROCESSING_COMMIT_OR_LEASE_UNCERTAIN")
	}
	return true, true, nil
}
