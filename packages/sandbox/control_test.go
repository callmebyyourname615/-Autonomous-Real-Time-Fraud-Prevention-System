package sandbox

import (
	"crypto/rand"
	"crypto/rsa"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestControlSigningSeparation(t *testing.T) {
	keys := make([]*rsa.PrivateKey, 4)
	for i := range keys {
		var err error
		keys[i], err = rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
	}
	payment := &MockHandler{signer: keys[1], keys: map[string]*rsa.PublicKey{"SIM-BANK-A": &keys[0].PublicKey}}
	for _, tc := range []struct {
		name                     string
		reconciliation, operator int
		valid                    bool
	}{
		{"separate", 2, 3, true},
		{"reconciliation/payment", 0, 3, false},
		{"reconciliation/response", 1, 3, false},
		{"metrics/payment", 2, 0, false},
		{"metrics/response", 2, 1, false},
		{"metrics/reconciliation", 2, 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewControlHandler(payment, Store{Pool: &pgxpool.Pool{}},
				map[string]ReconciliationActor{"SIM-RECONCILER": {Key: &keys[tc.reconciliation].PublicKey, Members: []string{"SIM-BANK-A"}}},
				map[string]*rsa.PublicKey{"SIM-OPERATOR": &keys[tc.operator].PublicKey})
			if (err == nil) != tc.valid {
				t.Fatalf("signing separation: %v", err)
			}
		})
	}
}
