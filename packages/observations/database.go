package observations

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed schema.sql
var schemaSQL string

//go:embed schema_002_typed.sql
var typedSchemaSQL string

const producerDigest = "b71022c934f916da305b8fa297c4ce7c77faa0d0f6acc410c590ef8c47f86459"

const sourceIndexSQL = `CREATE INDEX CONCURRENTLY transfer_outbox_observation_scope_due
 ON fraud_core.transfer_outbox (((payload->>'frommember') COLLATE "C"),((payload->>'tomember') COLLATE "C"),available_at,event_id)
 WHERE processed_at IS NULL AND quarantined_at IS NULL`

func schemaDigest() string { v := sha256.Sum256([]byte(schemaSQL)); return hex.EncodeToString(v[:]) }
func typedSchemaDigest() string {
	v := sha256.Sum256([]byte(typedSchemaSQL))
	return hex.EncodeToString(v[:])
}
func failure(code string) error { return errors.New(code) }

func openPool(ctx context.Context, c *Configuration, admin bool) (*pgxpool.Pool, error) {
	variable := "LMPS_OBSERVATION_DATABASE_URL"
	if admin {
		variable = "LMPS_OBSERVATION_ADMIN_DATABASE_URL"
	}
	return openNamedPool(ctx, c, admin, variable, c.Consumer)
}

func openNamedPool(ctx context.Context, c *Configuration, admin bool, variable, consumer string) (*pgxpool.Pool, error) {
	u, err := url.Parse(os.Getenv(variable))
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Hostname() != "127.0.0.1" ||
		u.Port() == "" || u.Path != "/"+c.Database || u.User == nil || u.User.Username() == "" || u.Fragment != "" {
		return nil, failure("INVALID_OBSERVATION_DATABASE_ENDPOINT")
	}
	q := u.Query()
	for key := range q {
		if key != "sslmode" && key != "sslrootcert" {
			return nil, failure("OBSERVATION_CONNECTION_OVERRIDE_REJECTED")
		}
	}
	q.Set("target_session_attrs", "read-write")
	if variable == "LMPS_OBSERVATION_QUERY_DATABASE_URL" {
		q.Set("target_session_attrs", "primary")
	}
	u.RawQuery = q.Encode()
	config, err := pgxpool.ParseConfig(u.String())
	if err != nil {
		return nil, failure("INVALID_OBSERVATION_DATABASE_ENDPOINT")
	}
	conn := config.ConnConfig
	if conn.Host != "127.0.0.1" || conn.Database != c.Database || (!admin && conn.User != consumer) ||
		(c.Mode == "OBSERVATION_SHADOW" && conn.Port != 5432) {
		return nil, failure("OBSERVATION_DATABASE_IDENTITY_MISMATCH")
	}
	for _, f := range conn.Fallbacks {
		if f.Host != conn.Host || f.Port != conn.Port {
			return nil, failure("OBSERVATION_DATABASE_FALLBACK_REJECTED")
		}
	}
	config.MaxConns = 4
	conn.ConnectTimeout = 5 * time.Second
	conn.RuntimeParams = map[string]string{"application_name": "lmps-observation-intake", "timezone": "UTC", "search_path": "pg_catalog", "statement_timeout": "5000", "lock_timeout": "2000"}
	conn.RuntimeParams["lmps.observation_identity_version"] = "2"
	if variable == "LMPS_OBSERVATION_QUERY_DATABASE_URL" {
		conn.RuntimeParams["application_name"] = "lmps-core-query"
		conn.RuntimeParams["default_transaction_read_only"] = "on"
	}
	if admin {
		conn.RuntimeParams["statement_timeout"] = "60000"
		// Concurrent index builds must wait for active source transactions.
		conn.RuntimeParams["lock_timeout"] = "30000"
	}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, failure("OBSERVATION_DATABASE_UNAVAILABLE")
	}
	var database, user, session, encoding string
	var replica bool
	err = pool.QueryRow(ctx, "SELECT current_database(),current_user,session_user,pg_is_in_recovery(),current_setting('server_encoding')").Scan(&database, &user, &session, &replica, &encoding)
	if err != nil || replica || encoding != "UTF8" || database != c.Database || (!admin && (user != consumer || session != consumer)) {
		pool.Close()
		return nil, failure("OBSERVATION_PRIMARY_OR_IDENTITY_UNAVAILABLE")
	}
	return pool, nil
}

func verifyProducer(ctx context.Context, pool *pgxpool.Pool) error {
	var digest string
	if err := pool.QueryRow(ctx, `SELECT sha256 FROM fraud_core.schema_migrations WHERE version=15`).Scan(&digest); err != nil || digest != producerDigest {
		return failure("OBSERVATION_PRODUCER_MIGRATION_MISMATCH")
	}
	return nil
}

func migrate(ctx context.Context, pool *pgxpool.Pool) error {
	if err := verifyProducer(ctx, pool); err != nil {
		return err
	}
	var namespace bool
	if pool.QueryRow(ctx, "SELECT to_regnamespace('fraud_ingest') IS NOT NULL").Scan(&namespace) != nil {
		return failure("OBSERVATION_SCHEMA_INSPECTION_FAILED")
	}
	if namespace {
		var prior string
		if pool.QueryRow(ctx, "SELECT sha256 FROM fraud_ingest.schema_migrations WHERE version=1").Scan(&prior) != nil || prior != schemaDigest() {
			return failure("OBSERVATION_MIGRATION_CHECKSUM_MISMATCH")
		}
	}
	indexDigest, err := prepareIndex(ctx, pool)
	if err != nil {
		return err
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return failure("OBSERVATION_MIGRATION_UNAVAILABLE")
	}
	defer tx.Rollback(context.Background())
	var locked bool
	if tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock(15701000)").Scan(&locked) != nil || !locked {
		return failure("OBSERVATION_ADMIN_OPERATION_BUSY")
	}
	var exists bool
	if tx.QueryRow(ctx, "SELECT to_regnamespace('fraud_ingest') IS NOT NULL").Scan(&exists) != nil {
		return failure("OBSERVATION_SCHEMA_INSPECTION_FAILED")
	}
	if _, err = tx.Exec(ctx, "SET LOCAL lock_timeout='2s'; SET LOCAL statement_timeout='30s'"); err != nil {
		return failure("OBSERVATION_MIGRATION_BUDGET_FAILED")
	}
	if exists {
		var digest, sourceIndex string
		if tx.QueryRow(ctx, "SELECT sha256,source_index_sha256 FROM fraud_ingest.schema_migrations WHERE version=1").Scan(&digest, &sourceIndex) != nil || digest != schemaDigest() || sourceIndex != indexDigest {
			return failure("OBSERVATION_MIGRATION_CHECKSUM_MISMATCH")
		}
	} else {
		if _, err = tx.Exec(ctx, schemaSQL); err != nil {
			return failure("OBSERVATION_MIGRATION_DDL_FAILED")
		}
		if _, err = tx.Exec(ctx, "INSERT INTO fraud_ingest.schema_migrations(version,sha256,source_index_sha256) VALUES(1,$1,$2)", schemaDigest(), indexDigest); err != nil {
			return failure("OBSERVATION_MIGRATION_LEDGER_FAILED")
		}
	}
	var unsupported bool
	if tx.QueryRow(ctx, "SELECT EXISTS(SELECT FROM fraud_ingest.schema_migrations WHERE version NOT IN (1,2))").Scan(&unsupported) != nil || unsupported {
		return failure("OBSERVATION_MIGRATION_VERSION_UNSUPPORTED")
	}
	var digest, sourceIndex string
	err = tx.QueryRow(ctx, "SELECT sha256,source_index_sha256 FROM fraud_ingest.schema_migrations WHERE version=2").Scan(&digest, &sourceIndex)
	if errors.Is(err, pgx.ErrNoRows) {
		if _, err = tx.Exec(ctx, typedSchemaSQL); err != nil {
			return failure("OBSERVATION_TYPED_MIGRATION_DDL_FAILED")
		}
		if _, err = tx.Exec(ctx, "INSERT INTO fraud_ingest.schema_migrations(version,sha256,source_index_sha256) VALUES(2,$1,$2)", typedSchemaDigest(), indexDigest); err != nil {
			return failure("OBSERVATION_TYPED_MIGRATION_LEDGER_FAILED")
		}
	} else if err != nil || digest != typedSchemaDigest() || sourceIndex != indexDigest {
		return failure("OBSERVATION_TYPED_MIGRATION_CHECKSUM_MISMATCH")
	}
	if tx.Commit(ctx) != nil {
		return failure("OBSERVATION_COMMIT_UNCERTAIN_CHECK_LEDGER")
	}
	return nil
}

// Concurrent index publication is separate from schema commit; an interrupted/unwitnessed build needs DBA review.
func prepareIndex(ctx context.Context, pool *pgxpool.Pool) (string, error) {
	var exists bool
	if pool.QueryRow(ctx, "SELECT to_regclass('fraud_core.transfer_outbox_observation_scope_due') IS NOT NULL").Scan(&exists) != nil {
		return "", failure("OBSERVATION_SOURCE_INDEX_INSPECTION_FAILED")
	}
	if !exists {
		if _, err := pool.Exec(ctx, sourceIndexSQL); err != nil {
			return "", failure("OBSERVATION_SOURCE_INDEX_INCOMPLETE_REVIEW_REQUIRED")
		}
	}
	var valid bool
	var definition string
	var comment *string
	err := pool.QueryRow(ctx, `SELECT indisvalid AND indisready AND indrelid='fraud_core.transfer_outbox'::regclass
  AND NOT indisunique AND indnkeyatts=4 AND indpred IS NOT NULL AND indexprs IS NOT NULL,
  pg_get_indexdef(indexrelid),obj_description(indexrelid,'pg_class') FROM pg_index
  WHERE indexrelid=to_regclass('fraud_core.transfer_outbox_observation_scope_due')`).Scan(&valid, &definition, &comment)
	if err != nil || !valid {
		return "", failure("OBSERVATION_SOURCE_INDEX_INCOMPLETE_REVIEW_REQUIRED")
	}
	hash := sha256.Sum256([]byte(definition))
	digest := hex.EncodeToString(hash[:])
	witness := "lmps-observation-scope-v1:" + digest
	if !exists {
		// Only a just-created index receives a witness; never adopt an unrelated existing object.
		if _, err = pool.Exec(ctx, "COMMENT ON INDEX fraud_core.transfer_outbox_observation_scope_due IS '"+witness+"'"); err != nil {
			return "", failure("OBSERVATION_SOURCE_INDEX_WITNESS_REVIEW_REQUIRED")
		}
	} else if comment == nil || *comment != witness {
		return "", failure("OBSERVATION_SOURCE_INDEX_WITNESS_REVIEW_REQUIRED")
	}
	return digest, nil
}

func configure(ctx context.Context, pool *pgxpool.Pool, c *Configuration) error {
	if c.ExpiresAt.After(time.Now().Add(7 * 24 * time.Hour)) {
		return failure("OBSERVATION_SCOPE_MAXIMUM_7_DAYS")
	}
	if err := verifyProducer(ctx, pool); err != nil {
		return err
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return failure("OBSERVATION_CONFIGURATION_UNAVAILABLE")
	}
	defer tx.Rollback(context.Background())
	var locked bool
	if tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock(15701000)").Scan(&locked) != nil || !locked {
		return failure("OBSERVATION_ADMIN_OPERATION_BUSY")
	}
	var digest string
	if tx.QueryRow(ctx, "SELECT sha256 FROM fraud_ingest.schema_migrations WHERE version=1").Scan(&digest) != nil || digest != schemaDigest() {
		return failure("OBSERVATION_MIGRATION_REQUIRED")
	}
	if tx.QueryRow(ctx, "SELECT sha256 FROM fraud_ingest.schema_migrations WHERE version=2").Scan(&digest) != nil || digest != typedSchemaDigest() {
		return failure("OBSERVATION_TYPED_MIGRATION_REQUIRED")
	}
	var permitted bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_roles r WHERE r.rolname=$1 AND r.rolcanlogin
  AND NOT(r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls))
  AND NOT EXISTS(SELECT FROM pg_roles r WHERE r.rolname<>$1 AND pg_has_role($1,r.oid,'MEMBER'))`, c.Consumer).Scan(&permitted)
	if err != nil || !permitted {
		return failure("SEPARATE_RESTRICTED_OBSERVATION_LOGIN_REQUIRED")
	}
	// All retained token versions are required until a separately reviewed identity migration retires them.
	rows, err := tx.Query(ctx, "SELECT version,fingerprint FROM fraud_ingest.token_versions ORDER BY version")
	if err != nil {
		return failure("OBSERVATION_KEY_BINDING_UNAVAILABLE")
	}
	for rows.Next() {
		var v, f string
		if rows.Scan(&v, &f) != nil || c.fingerprints[v] != f {
			rows.Close()
			return failure("OBSERVATION_KEY_CONTINUITY_REQUIRED")
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return failure("OBSERVATION_KEY_BINDING_UNAVAILABLE")
	}
	for _, k := range c.Keys {
		if _, err = tx.Exec(ctx, "INSERT INTO fraud_ingest.token_versions(version,fingerprint) VALUES($1,$2) ON CONFLICT(version) DO NOTHING", k.Version, c.fingerprints[k.Version]); err != nil {
			return failure("OBSERVATION_KEY_BINDING_CONFLICT")
		}
	}
	keys, _ := json.Marshal(c.fingerprints)
	_, err = tx.Exec(ctx, `INSERT INTO fraud_ingest.configurations(id,consumer,members,mode,key_fingerprints,token_contract,expires_at)
  VALUES($1,$2,$3,$4,$5::jsonb,$6,$7) ON CONFLICT(id) DO NOTHING`, c.id, c.Consumer, c.Members, c.Mode, string(keys), c.TokenContract, c.ExpiresAt)
	if err != nil {
		return failure("OBSERVATION_CONFIGURATION_WRITE_FAILED")
	}
	var prior string
	var enabled bool
	err = tx.QueryRow(ctx, "SELECT configuration,enabled FROM fraud_ingest.principals WHERE login=$1 FOR UPDATE", c.Consumer).Scan(&prior, &enabled)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return failure("OBSERVATION_SCOPE_INSPECTION_FAILED")
	}
	if err == nil && !enabled && prior == c.id {
		return failure("OBSERVATION_REVOKED_SCOPE_REQUIRES_NEW_CONFIGURATION")
	}
	if _, err = tx.Exec(ctx, `INSERT INTO fraud_ingest.principals(login,configuration) VALUES($1,$2)
  ON CONFLICT(login) DO UPDATE SET configuration=EXCLUDED.configuration,enabled=true`, c.Consumer, c.id); err != nil {
		return failure("OBSERVATION_SCOPE_WRITE_FAILED")
	}
	login := pgx.Identifier{c.Consumer}.Sanitize()
	if _, err = tx.Exec(ctx, "GRANT USAGE ON SCHEMA fraud_ingest TO "+login); err != nil {
		return failure("OBSERVATION_RUNTIME_GRANTS_FAILED")
	}
	for _, signature := range []string{"accept_observation(text,bigint,uuid,text,jsonb,jsonb)", "status(text)"} {
		if _, err = tx.Exec(ctx, "REVOKE EXECUTE ON FUNCTION fraud_ingest."+signature+" FROM "+login); err != nil {
			return failure("OBSERVATION_LEGACY_GRANTS_REVOKE_FAILED")
		}
	}
	for _, signature := range []string{"claim_observation(text,uuid)", "accept_observation_v2(text,bigint,uuid,text,jsonb,jsonb,text)", "retry_observation(text,bigint,uuid,text)", "heartbeat(text,text,integer,integer)", "status_v2(text)"} {
		if _, err = tx.Exec(ctx, "GRANT EXECUTE ON FUNCTION fraud_ingest."+signature+" TO "+login); err != nil {
			return failure("OBSERVATION_RUNTIME_GRANTS_FAILED")
		}
	}
	if tx.Commit(ctx) != nil {
		return failure("OBSERVATION_CONFIGURATION_COMMIT_UNCERTAIN")
	}
	return nil
}

type Status struct {
	IntakeReady            bool       `json:"intakeReady"`
	State                  *string    `json:"state"`
	LastSuccess            *time.Time `json:"lastSuccessAt"`
	Accepted               *int64     `json:"accepted"`
	Retried                *int64     `json:"retried"`
	SchemaSHA256           string     `json:"schemaSha256"`
	ProducerSHA256         string     `json:"producerSha256"`
	SourceGuards           bool       `json:"sourceGuardsEnabled"`
	IdentityVersion        int        `json:"identityVersion"`
	IdentityContract       string     `json:"identityContract"`
	IdentitySchemaSHA256   string     `json:"identitySchemaSha256"`
	IdentityGuards         bool       `json:"identityGuardsEnabled"`
	RuntimeIdentityVersion *int       `json:"runtimeIdentityVersion"`
}

func status(ctx context.Context, pool *pgxpool.Pool, c *Configuration) (Status, error) {
	var s Status
	var data []byte
	if pool.QueryRow(ctx, "SELECT fraud_ingest.status_v2($1)", c.id).Scan(&data) != nil || json.Unmarshal(data, &s) != nil {
		return s, failure("OBSERVATION_STORAGE_OR_SCOPE_UNAVAILABLE")
	}
	if s.SchemaSHA256 != schemaDigest() || s.ProducerSHA256 != producerDigest || !s.SourceGuards ||
		s.IdentityVersion != 2 || s.IdentityContract != IdentityContract || s.IdentitySchemaSHA256 != typedSchemaDigest() || !s.IdentityGuards {
		return s, failure("OBSERVATION_STORAGE_WITNESS_MISMATCH")
	}
	return s, nil
}
