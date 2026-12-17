// Command fraud-worker builds a point-in-time feature snapshot for a synthetic batch.
package main

import (
	"encoding/json"
	"errors"
	"log"
	"os"
	"strings"
	"time"

	"lmps-secure/packages/contracts"
)

type batch struct {
	Profiles  map[string]int64     `json:"profiles"`
	Transfers []contracts.Transfer `json:"transfers"`
}

func features(b batch) ([]contracts.Observation, error) {
	seen := map[string]contracts.Transfer{}
	windows := map[string][]time.Time{}
	var last time.Time
	var result []contracts.Observation
	for _, t := range b.Transfers {
		if prev, ok := seen[t.Reference]; ok {
			if prev != t {
				return nil, errors.New("conflicting reference")
			}
			continue
		}
		median := b.Profiles[t.Sender]
		if t.Time.IsZero() || t.Time.Before(last) || median <= 0 || t.Amount <= 0 ||
			!strings.HasPrefix(t.Reference, "SIM-") || !strings.HasPrefix(t.Sender, "SIM-") || !strings.HasPrefix(t.Receiver, "SIM-") {
			return nil, errors.New("expected chronological synthetic transfers with positive amounts and known senders")
		}
		seen[t.Reference] = t
		last = t.Time
		times := windows[t.Sender]
		cutoff := t.Time.Add(-5 * time.Minute)
		for len(times) > 0 && times[0].Before(cutoff) {
			times = times[1:]
		}
		windows[t.Sender] = append(times, t.Time)
		result = append(result, contracts.Observation{Transfer: t, Median: median, Attempts: len(times) + 1})
	}
	if len(result) == 0 {
		return nil, errors.New("empty batch")
	}
	return result, nil
}
func main() {
	var b batch
	if err := json.NewDecoder(os.Stdin).Decode(&b); err != nil {
		log.Fatal(err)
	}
	rows, err := features(b)
	if err != nil {
		log.Fatal(err)
	}
	if err := json.NewEncoder(os.Stdout).Encode(rows); err != nil {
		log.Fatal(err)
	}
}
