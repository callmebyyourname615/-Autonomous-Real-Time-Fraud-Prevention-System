//go:build integration

package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"reflect"
	"testing"
	"time"
)

func TestSchemaUpgradeCompatibility(t *testing.T) {
	if os.Getenv("LMPS_UPGRADE_FIXTURE") != "1" {
		t.Skip("run through the populated-upgrade scenario in tests/integration/migrations.py")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	admin := isolatedTestPool(t, ctx)
	store := NewStore(testRolePool(t, ctx, admin, "lmps_sandbox_writer"))
	for _, id := range []string{"SIM-COMPAT-OLD-ALLOW", "SIM-COMPAT-OLD-BLOCK", "SIM-COMPAT-AFTER-UPGRADE"} {
		original, err := store.Get(ctx, id)
		if err != nil || original.DecisionBusinessDate != "" {
			t.Fatalf("cannot read the old decision without an added date: %v", err)
		}
		var p Payment
		if err := json.Unmarshal(original.Payload, &p); err != nil {
			t.Fatal(err)
		}
		p.RequestedAt = time.Now().UTC()
		fresh, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		retry, err := store.Decide(ctx, p, fresh, original.Signature, 100)
		if err != nil || !reflect.DeepEqual(retry.Result, original.Result) || retry.Fingerprint != original.Fingerprint ||
			!bytes.Equal(retry.Payload, original.Payload) || !bytes.Equal(retry.Signature, original.Signature) {
			t.Fatalf("current store changed a legacy decision or its original bytes: %v", err)
		}
	}
	p := Payment{Member: "SIM-BANK-A", Service: "SIM-TRANSFER", IdempotencyKey: "SIM-COMPAT-CURRENT",
		Reference: "SIM-COMPAT-CURRENT", Sender: "SIM-COMPAT-CURRENT", Receiver: "SIM-RECIPIENT",
		Amount: 100, Currency: "LAK", RequestedAt: time.Now().UTC()}
	body, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	// This fixture checks storage compatibility only, never signature authentication or dispatch.
	current, err := store.Decide(ctx, p, body, bytes.Repeat([]byte{'S'}, 128), 100)
	if err != nil || current.DecisionBusinessDate == "" || current.State != "READY" {
		t.Fatalf("current writer failed after the populated upgrade: %v", err)
	}
	retry, err := store.Decide(ctx, p, body, current.Signature, 100)
	if err != nil || !reflect.DeepEqual(retry.Result, current.Result) {
		t.Fatal("new decision was not retry stable")
	}
	for _, table := range []string{"mock_requests", "mock_events", "mock_outbox"} {
		var count int
		if err := admin.QueryRow(ctx, "SELECT count(*) FROM sandbox."+table).Scan(&count); err != nil || count != 4 {
			t.Fatalf("upgrade compatibility created extra %s rows: %v", table, err)
		}
	}
	t.Log("restricted current writer reused 3 legacy decisions and added exactly 1 versioned decision/event/outbox row")
}
