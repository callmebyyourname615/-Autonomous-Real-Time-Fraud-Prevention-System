package main

import (
	"lmps-secure/packages/contracts"
	"testing"
	"time"
)

func TestWindowAndRetry(t *testing.T) {
	a := contracts.Transfer{Reference: "SIM-1", Sender: "SIM-A", Receiver: "SIM-B", Amount: 10, Time: time.Unix(1, 0)}
	b, c := a, a
	b.Reference, b.Time = "SIM-2", a.Time.Add(5*time.Minute)
	c.Reference, c.Time = "SIM-3", b.Time.Add(time.Second)
	input := batch{map[string]int64{"SIM-A": 5}, []contracts.Transfer{a, a, b, c}}
	rows, err := features(input)
	if err != nil || len(rows) != 3 || rows[1].Attempts != 2 || rows[2].Attempts != 2 {
		t.Fatalf("%+v %v", rows, err)
	}
	input.Transfers[1].Amount++
	if _, err := features(input); err == nil {
		t.Fatal("expected conflict")
	}
}
