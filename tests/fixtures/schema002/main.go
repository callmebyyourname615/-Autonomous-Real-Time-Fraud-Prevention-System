// Command schema002 is a frozen SQL-contract fixture, not a historical service release.
// It never registers payment routes, forwards requests or applies migrations.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"time"

	"github.com/jackc/pgx/v5"
)

// Keep these independent of current sandbox types to preserve the old JSON shape.
type payment struct {
	Member         string    `json:"member"`
	Service        string    `json:"service"`
	IdempotencyKey string    `json:"idempotencyKey"`
	Reference      string    `json:"reference"`
	Sender         string    `json:"sender"`
	Receiver       string    `json:"receiver"`
	Amount         int64     `json:"amountLak"`
	Currency       string    `json:"currency"`
	RequestedAt    time.Time `json:"requestedAt"`
}

type result struct {
	RequestID      string    `json:"requestId"`
	Mode           string    `json:"mode"`
	Action         string    `json:"action"`
	State          string    `json:"state"`
	Score          int       `json:"score"`
	Attempts       int       `json:"attempts5m"`
	PolicyVersion  string    `json:"policyVersion"`
	ModelVersion   string    `json:"modelVersion"`
	FeatureVersion string    `json:"featureVersion"`
	DecidedAt      time.Time `json:"decidedAt"`
}

func insert(ctx context.Context, conn *pgx.Conn, id, action, state string) error {
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	p := payment{Member: "SIM-BANK-A", Service: "SIM-TRANSFER", IdempotencyKey: id,
		Reference: id, Sender: "SIM-COMPAT", Receiver: "SIM-RECIPIENT", Amount: 100,
		Currency: "LAK", RequestedAt: time.Now().UTC()}
	financial := p
	financial.RequestedAt = time.Time{}
	encoded, err := json.Marshal(financial)
	if err != nil {
		return err
	}
	hash := sha256.Sum256(encoded)
	fingerprint := hex.EncodeToString(hash[:])
	var stored []byte
	var previous string
	err = tx.QueryRow(ctx, `SELECT decision,fingerprint FROM sandbox.mock_requests
		WHERE member=$1 AND service=$2 AND idempotency_key=$3`, p.Member, p.Service, id).Scan(&stored, &previous)
	if err == nil {
		if previous != fingerprint {
			return errors.New("fixture retry fingerprint changed")
		}
		var old result
		if err := json.Unmarshal(stored, &old); err != nil || old.RequestID != id {
			return errors.New("fixture cannot decode the existing decision")
		}
		return tx.Commit(ctx)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return err
	}
	body, err := json.Marshal(p)
	if err != nil {
		return err
	}
	score := 6
	if action == "BLOCK" {
		score = 80
	}
	decision, err := json.Marshal(result{RequestID: id, Mode: "SYNTHETIC", Action: action, State: state,
		Score: score, Attempts: 1, PolicyVersion: "synthetic-points-v1", ModelVersion: "synthetic-median-v1",
		FeatureVersion: "synthetic-5m-v1", DecidedAt: now.UTC()})
	if err != nil {
		return err
	}
	// Deliberately not an RSA signature: these rows test storage, never HTTP authentication.
	signature := bytes.Repeat([]byte{'S'}, 128)
	_, err = tx.Exec(ctx, `INSERT INTO sandbox.mock_requests
		(request_id,member,service,idempotency_key,fingerprint,sender,currency,observed_at,payload,signature,action,state,decision)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`, id, p.Member, p.Service, id,
		fingerprint, p.Sender, p.Currency, now, body, signature, action, state, decision)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO sandbox.mock_events(event_id,request_id,kind,state) VALUES($1,$2,'DECISION',$3)`, id+":decision", id, state); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO sandbox.mock_outbox(event_id) VALUES($1)`, id+":decision"); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func run() error {
	if len(os.Args) != 2 || (os.Args[1] != "seed" && os.Args[1] != "append" && os.Args[1] != "read") {
		return errors.New("expected seed, append or read")
	}
	dsn := os.Getenv("LMPS_TEST_DATABASE_URL")
	endpoint, err := url.Parse(dsn)
	if err != nil || os.Getenv("LMPS_ISOLATED_TESTS") != "1" || endpoint.Hostname() != "127.0.0.1" ||
		endpoint.User.Username() != "lmps_test" || endpoint.Path != "/postgres" || os.Getenv("LMPS_TEST_CLUSTER_ID") == "" {
		return errors.New("run only through the disposable migration harness")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return errors.New("cannot connect to the isolated fixture")
	}
	defer conn.Close(ctx)
	var cluster string
	if err := conn.QueryRow(ctx, `SELECT system_identifier::text FROM pg_control_system()`).Scan(&cluster); err != nil || cluster != os.Getenv("LMPS_TEST_CLUSTER_ID") {
		return errors.New("refusing a different cluster")
	}
	if os.Args[1] == "seed" {
		if err := insert(ctx, conn, "SIM-COMPAT-OLD-ALLOW", "ALLOW", "READY"); err != nil {
			return err
		}
		if err := insert(ctx, conn, "SIM-COMPAT-OLD-BLOCK", "BLOCK", "BLOCKED"); err != nil {
			return err
		}
	}
	if os.Args[1] == "append" {
		if err := insert(ctx, conn, "SIM-COMPAT-AFTER-UPGRADE", "ALLOW", "READY"); err != nil {
			return err
		}
	}
	rows, err := conn.Query(ctx, `SELECT decision,state FROM sandbox.mock_requests ORDER BY request_id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var data []byte
		var state string
		if err := rows.Scan(&data, &state); err != nil {
			return err
		}
		var decision result
		if err := json.Unmarshal(data, &decision); err != nil || decision.Mode != "SYNTHETIC" || decision.DecidedAt.IsZero() {
			return errors.New("cannot read the stored decision with schema-002 types")
		}
		count++
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]int{"requests": count})
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "Schema-002 fixture failed:", err)
		os.Exit(1)
	}
}
