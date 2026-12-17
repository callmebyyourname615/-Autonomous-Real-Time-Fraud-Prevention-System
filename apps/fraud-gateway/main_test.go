package main

import (
	"lmps-secure/packages/contracts"
	"net/http/httptest"
	"testing"
)

func TestContext(t *testing.T) {
	for _, tc := range []struct {
		median   int64
		attempts int
		want     string
	}{{100, 1, "ALLOW"}, {10, 1, "MONITOR"}, {10, 4, "BLOCK"}} {
		row := contracts.Observation{Transfer: contracts.Transfer{Amount: 100}, Median: tc.median, Attempts: tc.attempts}
		if got := assess(row).Action; got != tc.want {
			t.Errorf("got %s want %s", got, tc.want)
		}
	}
}

func TestNoPayments(t *testing.T) {
	w := httptest.NewRecorder()
	routes(nil).ServeHTTP(w, httptest.NewRequest("POST", "/transfer", nil))
	if w.Code != 404 {
		t.Fatal(w.Code)
	}
}

func TestLargeAttemptCounterCannotOverflowScore(t *testing.T) {
	row := contracts.Observation{Transfer: contracts.Transfer{Amount: 100}, Median: 10,
		Attempts: int(^uint(0) >> 1)}
	result := assess(row)
	if result.Score != 100 || result.Action != "BLOCK" {
		t.Fatalf("counter overflow changed the synthetic decision: %+v", result)
	}
}
