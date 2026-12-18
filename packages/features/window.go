// Package features shares the exact synthetic window calculator between replay and serving.
package features

import (
	"errors"
	"lmps-secure/packages/contracts"
	"strconv"
	"time"
)

type Window struct {
	entries    []contracts.Transfer
	heads      [5]int
	recipients map[string]int
	total      int64
}

var attemptWindows = [...]time.Duration{time.Minute, 5 * time.Minute, 10 * time.Minute, time.Hour, 24 * time.Hour}

func (w *Window) Add(t contracts.Transfer) (*contracts.VelocitySignals, int, error) {
	if w.recipients == nil {
		w.recipients = map[string]int{}
	}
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
