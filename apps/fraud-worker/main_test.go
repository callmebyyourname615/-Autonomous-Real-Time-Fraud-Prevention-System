package main

import (
	"fmt"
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

func TestVelocityBoundariesRecipientsValuesAndEquivalentTimeRetry(t *testing.T) {
	start := time.Unix(1, 0).UTC()
	a := contracts.Transfer{Reference: "SIM-1", Sender: "SIM-A", Receiver: "SIM-R1", Amount: 10, Time: start}
	b, c, d, e := a, a, a, a
	b.Reference, b.Time, b.Amount = "SIM-2", start.Add(time.Minute), 20
	c.Reference, c.Time, c.Amount, c.Receiver = "SIM-3", start.Add(61*time.Second), 30, "SIM-R2"
	d.Reference, d.Time, d.Amount, d.Receiver = "SIM-4", start.Add(5*time.Minute), 40, "SIM-R3"
	e.Reference, e.Time, e.Amount, e.Receiver = "SIM-5", start.Add(301*time.Second), 50, "SIM-R3"
	retry := a
	retry.Time = a.Time.In(time.FixedZone("ICT", 7*3600))
	rows, err := features(batch{map[string]int64{"SIM-A": 10}, []contracts.Transfer{a, retry, b, c, d, e}})
	if err != nil || len(rows) != 5 {
		t.Fatalf("retry/time normalization failed: %v", err)
	}
	if rows[1].Signals.Attempts1m != 2 || rows[2].Signals.Attempts1m != 2 ||
		rows[2].Signals.DistinctRecipients5m != 2 || rows[2].Signals.AttemptAmount5m != "60" ||
		rows[3].Attempts != 4 || rows[3].Signals.Attempts1m != 1 || rows[4].Signals.AttemptAmount5m != "140" {
		t.Fatal("window boundary, recipient or attempted amount definition drifted")
	}
	a.Amount = int64(1<<63 - 1)
	b.Amount = 1
	if _, err := features(batch{map[string]int64{"SIM-A": 10}, []contracts.Transfer{a, b}}); err == nil {
		t.Fatal("cumulative value overflow was accepted")
	}
}

func TestLongReplayCompactsExpiredWindows(t *testing.T) {
	var transfers []contracts.Transfer
	for i := 0; i < 5000; i++ {
		transfers = append(transfers, contracts.Transfer{Reference: fmt.Sprintf("SIM-%d", i), Sender: "SIM-A",
			Receiver: fmt.Sprintf("SIM-R%d", i%3), Amount: 1, Time: time.Unix(int64(i)*60, 0)})
	}
	rows, err := features(batch{map[string]int64{"SIM-A": 1}, transfers})
	if err != nil {
		t.Fatal(err)
	}
	for _, index := range []int{1500, 3000, 4999} {
		if rows[index].Attempts != 6 || rows[index].Signals.Attempts1m != 2 ||
			rows[index].Signals.Attempts10m != 11 || rows[index].Signals.Attempts1h != 61 || rows[index].Signals.Attempts24h != 1441 ||
			rows[index].Signals.DistinctRecipients5m != 3 || rows[index].Signals.AttemptAmount5m != "6" {
			t.Fatalf("compaction changed historical features at row %d", index)
		}
	}
}

func TestEveryAttemptWindowHasExactCutoffAndExpiry(t *testing.T) {
	for index, width := range []time.Duration{time.Minute, 5 * time.Minute, 10 * time.Minute, time.Hour, 24 * time.Hour} {
		t.Run(width.String(), func(t *testing.T) {
			start := time.Unix(1, 0)
			a := contracts.Transfer{Reference: "SIM-A1", Sender: "SIM-A", Receiver: "SIM-R", Amount: 1, Time: start}
			b, c := a, a
			b.Reference, b.Time = "SIM-A2", start.Add(width)
			c.Reference, c.Time = "SIM-A3", b.Time.Add(time.Second)
			rows, err := features(batch{map[string]int64{"SIM-A": 1}, []contracts.Transfer{a, b, c}})
			if err != nil {
				t.Fatal(err)
			}
			count := func(row contracts.Observation) int {
				return []int{row.Signals.Attempts1m, row.Attempts, row.Signals.Attempts10m,
					row.Signals.Attempts1h, row.Signals.Attempts24h}[index]
			}
			if count(rows[0]) != 1 || count(rows[1]) != 2 || count(rows[2]) != 2 {
				t.Fatal("window cutoff or one-second expiry changed")
			}
		})
	}
}
