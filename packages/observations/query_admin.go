package observations

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"os"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed query.sql
var querySQL string

func queryDigest() string {
	h := sha256.Sum256([]byte(querySQL))
	return hex.EncodeToString(h[:])
}

// Query administration has its own lineage; it never applies an intake migration or creates a database role.
func queryAdmin(ctx context.Context, pool *pgxpool.Pool, c *Configuration, migrate bool) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return failure("CORE_QUERY_ADMIN_UNAVAILABLE")
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(ctx, "SET LOCAL lock_timeout='1s'; SET LOCAL statement_timeout='30s'"); err != nil {
		return failure("CORE_QUERY_ADMIN_UNAVAILABLE")
	}
	if err = verifyInspectionScope(ctx, tx, c); err != nil {
		return err
	}
	var locked, exists bool
	if tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock(15709001),to_regclass('fraud_query.schema_migrations') IS NOT NULL").Scan(&locked, &exists) != nil || !locked {
		return failure("CORE_QUERY_ADMIN_UNAVAILABLE")
	}
	if !exists {
		if !migrate {
			return failure("CORE_QUERY_SCHEMA_UNAVAILABLE")
		}
		if _, err = tx.Exec(ctx, querySQL); err != nil {
			return failure("CORE_QUERY_MIGRATION_UNAVAILABLE")
		}
		if _, err = tx.Exec(ctx, "INSERT INTO fraud_query.schema_migrations(version,sha256) VALUES(1,$1)", queryDigest()); err != nil {
			return failure("CORE_QUERY_MIGRATION_UNAVAILABLE")
		}
	}
	var valid bool
	if tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM fraud_query.schema_migrations WHERE version=1 AND sha256=$1)
 AND NOT EXISTS(SELECT FROM fraud_query.schema_migrations WHERE version NOT IN (1,2)
 OR (version=1 AND sha256<>$1) OR (version=2 AND sha256<>$2))
 AND (SELECT nspowner=(SELECT oid FROM pg_roles WHERE rolname=current_user) FROM pg_namespace WHERE nspname='fraud_query')
 AND NOT EXISTS(SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
	 WHERE n.nspname='fraud_query' AND (NOT p.prosecdef OR p.proowner<>(SELECT oid FROM pg_roles WHERE rolname=current_user)))`, queryDigest(), queryScopeDigest()).Scan(&valid) != nil || !valid {
		return failure("CORE_QUERY_SCHEMA_MISMATCH")
	}
	if !migrate {
		role := os.Getenv("LMPS_OBSERVATION_QUERY_ROLE")
		caps := strings.Split(os.Getenv("LMPS_OBSERVATION_QUERY_CAPABILITIES"), ",")
		if !loginPattern.MatchString(role) || role == c.Consumer || len(caps) < 1 || len(caps) > 4 {
			return failure("CORE_QUERY_INVALID_BINDING")
		}
		seen := map[string]bool{}
		for _, cap := range caps {
			if seen[cap] {
				return failure("CORE_QUERY_INVALID_BINDING")
			}
			seen[cap] = true
			if cap != "transactions.read" && cap != "overview.read" && cap != "health.read" && cap != "capabilities.read" {
				return failure("CORE_QUERY_INVALID_BINDING")
			}
		}
		if tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_roles r WHERE r.rolname=$1 AND r.rolname<>current_user
 AND NOT (r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls)
 AND NOT EXISTS(SELECT FROM pg_auth_members WHERE member=r.oid))`, role).Scan(&valid) != nil || !valid {
			return failure("CORE_QUERY_INVALID_BINDING")
		}
		if _, err = tx.Exec(ctx, `INSERT INTO fraud_query.principals(login,configuration,capabilities,expires_at) VALUES($1,$2,$3,$4)
 ON CONFLICT(login) DO UPDATE SET configuration=excluded.configuration,capabilities=excluded.capabilities,
 expires_at=excluded.expires_at,enabled=true`, role, c.id, caps, c.ExpiresAt); err != nil {
			return failure("CORE_QUERY_BINDING_UNAVAILABLE")
		}
		var scoped bool
		if tx.QueryRow(ctx, "SELECT EXISTS(SELECT FROM fraud_query.schema_migrations WHERE version=2 AND sha256=$1)", queryScopeDigest()).Scan(&scoped) != nil {
			return failure("CORE_QUERY_SCHEMA_MISMATCH")
		}
		name := pgx.Identifier{role}.Sanitize()
		for _, statement := range []string{
			"GRANT USAGE ON SCHEMA fraud_query TO " + name,
			"GRANT EXECUTE ON FUNCTION fraud_query.context(text,text) TO " + name,
			"GRANT EXECUTE ON FUNCTION fraud_query.read(text,text,text,timestamptz,timestamptz,bigint,bigint,bigint,timestamp,text,text) TO " + name,
		} {
			if _, err = tx.Exec(ctx, statement); err != nil {
				return failure("CORE_QUERY_BINDING_UNAVAILABLE")
			}
		}
		if scoped {
			for _, signature := range []string{"context_scoped(text,text,text[],text[])", "read_scoped(text,text,text,timestamptz,timestamptz,bigint,bigint,bigint,timestamp,text,text,text[],text[])"} {
				if _, err = tx.Exec(ctx, "GRANT EXECUTE ON FUNCTION fraud_query."+signature+" TO "+name); err != nil {
					return failure("CORE_QUERY_BINDING_UNAVAILABLE")
				}
			}
		}

	}
	if tx.Commit(ctx) != nil {
		return failure("CORE_QUERY_ADMIN_COMMIT_UNCERTAIN")
	}
	return nil
}

// queryScopeAdmin applies only the additive read-scope lineage, never a source/ingest migration.
func queryScopeAdmin(ctx context.Context, pool *pgxpool.Pool, c *Configuration) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return failure("CORE_QUERY_ADMIN_UNAVAILABLE")
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(ctx, "SET LOCAL lock_timeout='1s';SET LOCAL statement_timeout='30s'"); err != nil {
		return failure("CORE_QUERY_ADMIN_UNAVAILABLE")
	}
	if err = verifyInspectionScope(ctx, tx, c); err != nil {
		return err
	}
	var valid bool
	if tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(15709001) AND EXISTS(SELECT FROM fraud_query.schema_migrations WHERE version=1 AND sha256=$1)
 AND (SELECT nspowner=(SELECT oid FROM pg_roles WHERE rolname=current_user) FROM pg_namespace WHERE nspname='fraud_query')`, queryDigest()).Scan(&valid) != nil || !valid {
		return failure("CORE_QUERY_SCHEMA_MISMATCH")
	}
	var exists bool
	if tx.QueryRow(ctx, "SELECT EXISTS(SELECT FROM fraud_query.schema_migrations WHERE version=2)").Scan(&exists) != nil {
		return failure("CORE_QUERY_SCHEMA_MISMATCH")
	}
	if !exists {
		if _, err = tx.Exec(ctx, queryScopeSQL); err != nil {
			return failure("CORE_QUERY_SCOPE_MIGRATION_UNAVAILABLE")
		}
		if _, err = tx.Exec(ctx, "INSERT INTO fraud_query.schema_migrations(version,sha256) VALUES(2,$1)", queryScopeDigest()); err != nil {
			return failure("CORE_QUERY_SCOPE_MIGRATION_UNAVAILABLE")
		}
	}
	if tx.QueryRow(ctx, "SELECT sha256=$1 FROM fraud_query.schema_migrations WHERE version=2", queryScopeDigest()).Scan(&valid) != nil || !valid {
		return failure("CORE_QUERY_SCHEMA_MISMATCH")
	}
	if tx.Commit(ctx) != nil {
		return failure("CORE_QUERY_ADMIN_COMMIT_UNCERTAIN")
	}
	return nil
}
