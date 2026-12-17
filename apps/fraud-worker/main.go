// Command fraud-worker builds a point-in-time feature snapshot for a synthetic batch.
package main

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"lmps-secure/packages/contracts"
)

type batch struct {
	Profiles  map[string]int64     `json:"profiles"`
	Transfers []contracts.Transfer `json:"transfers"`
}

type accountWindow struct {
	entries    []contracts.Transfer
	heads      [5]int
	recipients map[string]int
	total      int64
}

var attemptWindows = [...]time.Duration{time.Minute, 5 * time.Minute, 10 * time.Minute, time.Hour, 24 * time.Hour}

func (w *accountWindow) add(t contracts.Transfer) (*contracts.VelocitySignals, int, error) {
	previousFive := w.heads[1]
	for i, width := range attemptWindows {
		cutoff := t.Time.Add(-width)
		for w.heads[i] < len(w.entries) && w.entries[w.heads[i]].Time.Before(cutoff) {
			w.heads[i]++
		}
	}
	for i := previousFive; i < w.heads[1]; i++ {
		expired := w.entries[i]
		w.total -= expired.Amount
		w.recipients[expired.Receiver]--
		if w.recipients[expired.Receiver] == 0 {
			delete(w.recipients, expired.Receiver)
		}
	}
	const maxAmount = int64(1<<63 - 1)
	if w.total > maxAmount-t.Amount {
		return nil, 0, errors.New("synthetic attempted-value window overflow")
	}
	w.entries = append(w.entries, t)
	w.total += t.Amount
	w.recipients[t.Receiver]++
	count := len(w.entries) - w.heads[1]
	signals := &contracts.VelocitySignals{Version: "synthetic-velocity-v1", Attempts1m: len(w.entries) - w.heads[0],
		Attempts10m: len(w.entries) - w.heads[2], Attempts1h: len(w.entries) - w.heads[3], Attempts24h: len(w.entries) - w.heads[4],
		DistinctRecipients5m: len(w.recipients), AttemptAmount5m: strconv.FormatInt(w.total, 10)}
	oldest := w.heads[4]
	if oldest >= 1024 && oldest*2 >= len(w.entries) {
		w.entries = append([]contracts.Transfer(nil), w.entries[oldest:]...)
		for i := range w.heads {
			w.heads[i] -= oldest
		}
	}
	return signals, count, nil
}

func features(b batch) ([]contracts.Observation, error) {
	seen := map[string]contracts.Transfer{}
	windows := map[string]*accountWindow{}
	var last time.Time
	var result []contracts.Observation
	for _, t := range b.Transfers {
		if prev, ok := seen[t.Reference]; ok {
			if prev.Reference != t.Reference || !prev.Time.Equal(t.Time) || prev.Sender != t.Sender ||
				prev.Receiver != t.Receiver || prev.Amount != t.Amount {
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
		window := windows[t.Sender]
		if window == nil {
			window = &accountWindow{recipients: map[string]int{}}
			windows[t.Sender] = window
		}
		signals, count, err := window.add(t)
		if err != nil {
			return nil, err
		}
		result = append(result, contracts.Observation{Transfer: t, Median: median, Attempts: count, Signals: signals})
	}
	if len(result) == 0 {
		return nil, errors.New("empty batch")
	}
	return result, nil
}
func main() {
	var b batch
	decoder := json.NewDecoder(os.Stdin)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&b); err != nil {
		log.Fatal(err)
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		log.Fatal("trailing synthetic batch data")
	}
	rows, err := features(b)
	if err != nil {
		log.Fatal(err)
	}
	if err := json.NewEncoder(os.Stdout).Encode(rows); err != nil {
		log.Fatal(err)
	}
}
