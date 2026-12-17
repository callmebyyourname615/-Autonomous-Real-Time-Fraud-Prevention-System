//go:build integration

package sandbox

import (
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Called only after TestMockPaymentIntegrity verifies the disposable cluster identity.
func testRolePool(t *testing.T, ctx context.Context, admin *pgxpool.Pool, role string) *pgxpool.Pool {
	t.Helper()
	login, password := "sim_"+rand.Text(), rand.Text()
	var statement string
	if err := admin.QueryRow(ctx, `SELECT format('CREATE ROLE %I LOGIN INHERIT NOSUPERUSER
		NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L',$1::text,$2::text)`, login, password).
		Scan(&statement); err != nil {
		t.Fatal("cannot prepare isolated login")
	}
	if _, err := admin.Exec(ctx, statement); err != nil {
		t.Fatal("cannot create isolated login")
	}
	if _, err := admin.Exec(ctx, "GRANT "+pgx.Identifier{role}.Sanitize()+" TO "+pgx.Identifier{login}.Sanitize()); err != nil {
		t.Fatal("cannot grant isolated role membership")
	}
	config := admin.Config().Copy()
	config.ConnConfig.User, config.ConnConfig.Password = login, password
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal("cannot configure isolated runtime connection")
	}
	t.Cleanup(pool.Close)
	if err := pool.Ping(ctx); err != nil {
		t.Fatal("cannot authenticate isolated runtime login")
	}
	var current, session string
	var privileged bool
	if err := pool.QueryRow(ctx, `SELECT current_user,session_user,
		rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls
		FROM pg_roles WHERE rolname=current_user`).Scan(&current, &session, &privileged); err != nil ||
		current != login || session != login || privileged {
		t.Fatal("runtime did not authenticate as an unprivileged independent login")
	}
	return pool
}

func testDatabaseAccess(t *testing.T, ctx context.Context, admin, writer *pgxpool.Pool) {
	deny := func(t *testing.T, pool *pgxpool.Pool, statement string) {
		t.Helper()
		_, err := pool.Exec(ctx, statement)
		var pgError *pgconn.PgError
		if !errors.As(err, &pgError) || pgError.Code != "42501" {
			t.Fatalf("expected insufficient_privilege for %s: %v", statement, err)
		}
	}
	for _, statement := range []string{
		`UPDATE sandbox.mock_requests SET decision='{}' WHERE false`,
		`UPDATE sandbox.mock_requests SET payload='changed' WHERE false`,
		`UPDATE sandbox.mock_requests SET fingerprint=repeat('a',64) WHERE false`,
		`DELETE FROM sandbox.mock_requests WHERE false`,
		`TRUNCATE sandbox.mock_requests CASCADE`,
		`UPDATE sandbox.mock_events SET state='SUCCESS' WHERE false`,
		`DELETE FROM sandbox.mock_events WHERE false`,
		`INSERT INTO sandbox.mock_notification_reviews VALUES('SIM-X','SIM-X','SIM-X','Synthetic unauthorized review',now())`,
	} {
		deny(t, writer, statement)
	}
	var total int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM sandbox.mock_requests`).Scan(&total); err != nil || total == 0 {
		t.Fatal("access tests require nonempty synthetic payment fixtures")
	}
	for _, member := range []struct{ role, view, otherView, bank string }{
		{"lmps_sandbox_member_a", "member_a_decisions", "member_b_decisions", "SIM-BANK-A"},
		{"lmps_sandbox_member_b", "member_b_decisions", "member_a_decisions", "SIM-BANK-B"},
	} {
		t.Run(member.role, func(t *testing.T) {
			reader := testRolePool(t, ctx, admin, member.role)
			var expected, actual int
			if err := admin.QueryRow(ctx, `SELECT count(*) FROM sandbox.mock_requests WHERE member=$1`, member.bank).Scan(&expected); err != nil || expected == 0 {
				t.Fatal("member fixture is empty")
			}
			view := "sandbox." + pgx.Identifier{member.view}.Sanitize()
			if err := reader.QueryRow(ctx, "SELECT count(*) FROM "+view).Scan(&actual); err != nil || actual != expected {
				t.Fatal("member cannot read exactly its own decisions")
			}
			var otherID string
			if err := admin.QueryRow(ctx, `SELECT request_id FROM sandbox.mock_requests WHERE member<>$1 LIMIT 1`, member.bank).Scan(&otherID); err != nil {
				t.Fatal(err)
			}
			if _, err := reader.Exec(ctx, `SET lmps.member='SIM-BANK-B'`); err != nil {
				t.Fatal(err)
			}
			if err := reader.QueryRow(ctx, "SELECT count(*) FROM "+view+" WHERE request_id=$1", otherID).Scan(&actual); err != nil || actual != 0 {
				t.Fatal("caller-controlled claim exposed another member")
			}
			deny(t, reader, "SELECT * FROM sandbox."+pgx.Identifier{member.otherView}.Sanitize())
			deny(t, reader, `SELECT payload,signature FROM sandbox.mock_requests`)
			deny(t, reader, "UPDATE "+view+" SET state='SUCCESS' WHERE false")
			deny(t, reader, `SET ROLE lmps_sandbox_writer`)
		})
	}
	trainer := testRolePool(t, ctx, admin, "lmps_sandbox_trainer")
	analyst := testRolePool(t, ctx, admin, "lmps_sandbox_analyst")
	var count int
	if err := trainer.QueryRow(ctx, `SELECT count(*) FROM sandbox.training_observations`).Scan(&count); err != nil || count != total {
		t.Fatal("trainer cannot read fixture observations")
	}
	if err := analyst.QueryRow(ctx, `SELECT sum(decisions) FROM sandbox.decision_totals`).Scan(&count); err != nil || count != total {
		t.Fatal("analyst totals disagree with fixture decisions")
	}
	for view, expected := range map[string]string{
		"member_a_decisions":    "request_id,service,observed_at,action,state,synthetic_score",
		"member_b_decisions":    "request_id,service,observed_at,action,state,synthetic_score",
		"training_observations": "observed_at,currency,attempts_5m,synthetic_score",
		"decision_totals":       "decision_business_date,action,state,decisions",
	} {
		rows, err := admin.Query(ctx, "SELECT * FROM sandbox."+pgx.Identifier{view}.Sanitize()+" LIMIT 0")
		if err != nil {
			t.Fatal(err)
		}
		var columns []string
		for _, field := range rows.FieldDescriptions() {
			columns = append(columns, field.Name)
		}
		rows.Close()
		if strings.Join(columns, ",") != expected {
			t.Fatalf("unreviewed projection columns in %s", view)
		}
	}
	for _, runtime := range []*pgxpool.Pool{writer, trainer, analyst} {
		deny(t, runtime, `CREATE TABLE sandbox.unauthorized(id int)`)
		deny(t, runtime, `CREATE TABLE public.unauthorized(id int)`)
		deny(t, runtime, `CREATE TEMP TABLE unauthorized(id int)`)
		deny(t, runtime, `CREATE ROLE unauthorized`)
		deny(t, runtime, `SET ROLE lmps_sandbox_migrator`)
	}
	for _, reader := range []*pgxpool.Pool{trainer, analyst} {
		deny(t, reader, `SELECT * FROM sandbox.mock_requests`)
		deny(t, reader, `UPDATE sandbox.mock_requests SET state='SUCCESS' WHERE false`)
		deny(t, reader, `UPDATE sandbox.mock_events SET state='SUCCESS' WHERE false`)
	}
	for _, role := range []string{"lmps_sandbox_publisher", "lmps_sandbox_sink"} {
		runtime := testRolePool(t, ctx, admin, role)
		deny(t, runtime, `SELECT payload,signature FROM sandbox.mock_requests`)
		deny(t, runtime, `UPDATE sandbox.mock_requests SET state='SUCCESS' WHERE false`)
		deny(t, runtime, `DELETE FROM sandbox.mock_events WHERE false`)
		deny(t, runtime, `SET ROLE lmps_sandbox_migrator`)
	}
	// New objects created under the migration role must not silently become public.
	migrator := testRolePool(t, ctx, admin, "lmps_sandbox_migrator")
	tx, err := migrator.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollback(tx)
	for _, statement := range []string{`SET LOCAL ROLE lmps_sandbox_migrator`,
		`CREATE TABLE sandbox.permission_probe(id int)`,
		`CREATE FUNCTION sandbox.permission_probe_fn() RETURNS int LANGUAGE sql AS 'SELECT 1'`} {
		if _, err := tx.Exec(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	defer admin.Exec(ctx, `DROP TABLE sandbox.permission_probe; DROP FUNCTION sandbox.permission_probe_fn()`)
	for _, runtime := range []*pgxpool.Pool{writer, trainer, analyst} {
		deny(t, runtime, `SELECT * FROM sandbox.permission_probe`)
		deny(t, runtime, `SELECT sandbox.permission_probe_fn()`)
		deny(t, runtime, `ALTER TABLE sandbox.permission_probe ADD COLUMN changed int`)
	}
	t.Log("restricted logins passed writer immutability, member isolation, projection, DDL/escalation and future-object denial checks")
}
