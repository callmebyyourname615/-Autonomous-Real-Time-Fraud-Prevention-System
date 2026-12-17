// Package detection contains the shared synthetic replay policy, never a live fraud policy.
package detection

import (
	"lmps-secure/packages/contracts"
	"math/bits"
)

type Decision struct {
	contracts.Observation
	AmountPoints    int    `json:"amountPoints"`
	FrequencyPoints int    `json:"frequencyPoints"`
	Score           int    `json:"score"`
	Action          string `json:"action"`
}

// Assess requires positive amount/median and at least one authenticated attempt.
func Assess(o contracts.Observation) Decision {
	amount := 60
	if o.Amount/o.Median < 10 {
		// The ratio cap bounds the quotient; wide multiplication avoids amount overflow.
		hi, lo := bits.Mul64(uint64(o.Amount), 6)
		points, _ := bits.Div64(hi, lo, uint64(o.Median))
		amount = int(points)
	}
	frequency := min(40, min(o.Attempts-1, 3)*14)
	score := amount + frequency
	action := "ALLOW"
	if score >= 80 {
		action = "BLOCK"
	} else if score >= 40 {
		action = "MONITOR"
	}
	return Decision{o, amount, frequency, score, action}
}
