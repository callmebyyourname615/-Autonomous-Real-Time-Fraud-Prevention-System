package main

import "testing"

func TestCoreDatabaseBoundary(t *testing.T) {
	for _, tc := range []struct {
		dsn string
		ok  bool
	}{
		{"postgresql://lmps_core:test@127.0.0.1:15432/fraud_sandbox?sslmode=disable", true},
		{"", false},
		{"postgresql://lmps_core:test@localhost/fraud_sandbox", false},
		{"postgresql://lmps_core:test@192.0.2.1/fraud_sandbox", false},
		{"postgresql://postgres:test@127.0.0.1/fraud_sandbox", false},
		{"postgresql://lmps_core:test@127.0.0.1/production", false},
		{"postgresql://lmps_core:test@127.0.0.1/fraud_sandbox?host=192.0.2.1", false},
		{"postgresql://lmps_core:test@127.0.0.1/fraud_sandbox?dbname=production", false},
		{"postgresql://lmps_core:test@127.0.0.1/fraud_sandbox?user=postgres", false},
	} {
		_, err := sandboxPoolConfig(tc.dsn, "lmps_core")
		if (err == nil) != tc.ok {
			t.Errorf("unexpected core database boundary result: %v", err)
		}
	}
}
