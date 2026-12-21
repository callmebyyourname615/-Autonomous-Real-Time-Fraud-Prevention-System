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

const RuntimeNormalizationContract = "lmps-runtime-normalization-v1"

//go:embed normalization_runtime.sql
var normalizationRuntimeSQL string

func normalizationRuntimeDigest() string {
	h := sha256.Sum256([]byte(normalizationRuntimeSQL))
	return hex.EncodeToString(h[:])
}

// Registration is an operator declaration, never bank approval or scoring authorization.
func normalizationAdmin(ctx context.Context, pool *pgxpool.Pool, c *Configuration, configureOnly bool) (string, error) {
	var mapping *SourceMapping
	var err error
	var digest, reference any
	path, mappingSpecified := os.LookupEnv("LMPS_OBSERVATION_RUNTIME_MAPPING_FILE")
	if configureOnly {
		mapping, err = loadSourceMapping(path, c, time.Now().UTC())
		if err != nil {
			return "", err
		}
		ref := os.Getenv("LMPS_OBSERVATION_MAPPING_EVIDENCE_REF")
		if mapping == nil && ref != "" || mapping != nil && (!validText(ref, 256) || strings.TrimSpace(ref) == "" || c.Mode == "SYNTHETIC" && !strings.HasPrefix(ref, "SIM-")) {
			return "", failure("NORMALIZATION_DECLARATION_REFERENCE_REQUIRED")
		}
		if mapping != nil {
			digest, reference = mapping.digest, ref
		}
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return "", failure("NORMALIZATION_ADMIN_UNAVAILABLE")
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(ctx, "SET LOCAL lock_timeout='2s'; SET LOCAL statement_timeout='30s'"); err != nil {
		return "", failure("NORMALIZATION_ADMIN_UNAVAILABLE")
	}
	var locked bool
	if tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock(15703000)").Scan(&locked) != nil || !locked {
		return "", failure("NORMALIZATION_ADMIN_BUSY")
	}
	if err = verifyProcessingBase(ctx, tx, c); err != nil {
		return "", err
	}
	var registered string
	if tx.QueryRow(ctx, "SELECT sha256 FROM fraud_processing.schema_migrations WHERE version=1").Scan(&registered) != nil || registered != processingDigest() {
		return "", failure("NORMALIZATION_PREPARATION_MIGRATION_REQUIRED")
	}
	var bound bool
	if tx.QueryRow(ctx, "SELECT true FROM fraud_ingest.principals WHERE login=$1 AND configuration=$2 AND enabled FOR SHARE", c.Consumer, c.id).Scan(&bound) != nil || !bound {
		return "", failure("NORMALIZATION_SCOPE_UNAVAILABLE")
	}
	var exists bool
	if tx.QueryRow(ctx, "SELECT to_regclass('fraud_processing.normalization_migrations') IS NOT NULL").Scan(&exists) != nil {
		return "", failure("NORMALIZATION_SCHEMA_INSPECTION_FAILED")
	}
	if !exists && !configureOnly {
		if _, err = tx.Exec(ctx, normalizationRuntimeSQL); err != nil {
			return "", failure("NORMALIZATION_MIGRATION_DDL_FAILED")
		}
		if _, err = tx.Exec(ctx, "INSERT INTO fraud_processing.normalization_migrations(version,sha256) VALUES(1,$1)", normalizationRuntimeDigest()); err != nil {
			return "", failure("NORMALIZATION_MIGRATION_LEDGER_FAILED")
		}
	} else {
		var supported bool
		if tx.QueryRow(ctx, `SELECT sha256,(SELECT count(*)=1 FROM fraud_processing.normalization_migrations)
 FROM fraud_processing.normalization_migrations WHERE version=1`).Scan(&registered, &supported) != nil || !supported || registered != normalizationRuntimeDigest() {
			return "", failure("NORMALIZATION_MIGRATION_REQUIRED_OR_CHECKSUM_MISMATCH")
		}
	}
	var permitted bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_roles WHERE rolname=$1 AND rolcanlogin
 AND NOT(rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls))
 AND NOT EXISTS(SELECT FROM pg_roles WHERE rolname<>$1 AND pg_has_role($1,oid,'MEMBER'))
 AND NOT has_schema_privilege($1,'fraud_processing','CREATE')
 AND NOT EXISTS(SELECT FROM pg_class r JOIN pg_namespace n ON n.oid=r.relnamespace
  WHERE n.nspname='fraud_processing' AND r.relkind IN ('r','p')
   AND has_table_privilege($1,r.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE'))`, c.Consumer).Scan(&permitted)
	if err != nil || !permitted {
		return "", failure("NORMALIZATION_RESTRICTED_RUNTIME_REQUIRED")
	}
	var binding string
	if configureOnly {
		if mapping != nil {
			d := mapping.document
			_, err = tx.Exec(ctx, `INSERT INTO fraud_processing.source_mappings(consumer,digest,version,document,issued_at,expires_at,members)
 VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING`, c.Consumer, mapping.digest, d.Version, mapping.raw, d.IssuedAt, d.ExpiresAt, d.Members)
			if err != nil || tx.QueryRow(ctx, "SELECT digest FROM fraud_processing.source_mappings WHERE consumer=$1 AND version=$2", c.Consumer, d.Version).Scan(&registered) != nil || registered != mapping.digest {
				return "", failure("NORMALIZATION_MAPPING_VERSION_CONFLICT")
			}
		}
		var matches bool
		err = tx.QueryRow(ctx, `SELECT b.id::text,b.configuration=$2 AND (NOT $5::boolean OR
 (b.mapping_digest IS NOT DISTINCT FROM $3::text AND b.declaration_reference IS NOT DISTINCT FROM $4::text))
 FROM fraud_processing.normalization_bindings b
 JOIN fraud_processing.normalization_principals p ON p.binding=b.id WHERE p.consumer=$1 AND b.consumer=$1`,
			c.Consumer, c.id, digest, reference, mappingSpecified).Scan(&binding, &matches)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return "", failure("NORMALIZATION_BINDING_UNAVAILABLE")
		}
		if !matches {
			if tx.QueryRow(ctx, `INSERT INTO fraud_processing.normalization_bindings(consumer,configuration,mapping_digest,declaration_reference)
 VALUES($1,$2,$3,$4) RETURNING id::text`, c.Consumer, c.id, digest, reference).Scan(&binding) != nil {
				return "", failure("NORMALIZATION_BINDING_WRITE_FAILED")
			}
			if _, err = tx.Exec(ctx, `INSERT INTO fraud_processing.normalization_principals(consumer,binding) VALUES($1,$2::uuid)
 ON CONFLICT(consumer) DO UPDATE SET binding=EXCLUDED.binding`, c.Consumer, binding); err != nil {
				return "", failure("NORMALIZATION_BINDING_WRITE_FAILED")
			}
		}
		if _, err = tx.Exec(ctx, "GRANT EXECUTE ON FUNCTION fraud_processing.normalization_status(text) TO "+pgx.Identifier{c.Consumer}.Sanitize()); err != nil {
			return "", failure("NORMALIZATION_RUNTIME_GRANT_FAILED")
		}
	}
	if !c.ExpiresAt.After(time.Now()) {
		return "", failure("NORMALIZATION_SCOPE_EXPIRED")
	}
	if tx.Commit(ctx) != nil {
		return "", failure("NORMALIZATION_ADMIN_COMMIT_UNCERTAIN_CHECK_LEDGER")
	}
	return binding, nil
}

type NormalizationStatus struct {
	Ready            bool             `json:"normalizationReady"`
	Contract         string           `json:"normalizationContract"`
	SchemaSHA256     string           `json:"schemaSha256"`
	VersionSupported bool             `json:"schemaVersionSupported"`
	Guards           bool             `json:"normalizationGuardsEnabled"`
	PolicyMode       string           `json:"policyMode"`
	Binding          *string          `json:"bindingId"`
	MappingVersion   *string          `json:"selectedMappingVersion"`
	MappingExpiresAt *time.Time       `json:"mappingExpiresAt"`
	Coverage         string           `json:"coverage"`
	Processing       ProcessingStatus `json:"processing"`
}

func normalizationStatus(ctx context.Context, pool *pgxpool.Pool, c *Configuration) (NormalizationStatus, error) {
	var s NormalizationStatus
	var data []byte
	if pool.QueryRow(ctx, "SELECT fraud_processing.normalization_status($1)", c.id).Scan(&data) != nil || json.Unmarshal(data, &s) != nil {
		return s, failure("NORMALIZATION_STORAGE_OR_SCOPE_UNAVAILABLE")
	}
	return s, validateNormalizationStatus(s)
}

func validateNormalizationStatus(s NormalizationStatus) error {
	p, i := s.Processing, s.Processing.Intake
	if s.Contract != RuntimeNormalizationContract || s.SchemaSHA256 != normalizationRuntimeDigest() || !s.VersionSupported || !s.Guards ||
		p.Contract != ProcessingContract || p.SchemaSHA256 != processingDigest() || !p.VersionSupported || !p.Guards ||
		i.SchemaSHA256 != schemaDigest() || i.ProducerSHA256 != producerDigest || !i.SourceGuards ||
		i.IdentityVersion != 2 || i.IdentityContract != IdentityContract || i.IdentitySchemaSHA256 != typedSchemaDigest() || !i.IdentityGuards {
		return failure("NORMALIZATION_STORAGE_WITNESS_MISMATCH")
	}
	return nil
}
