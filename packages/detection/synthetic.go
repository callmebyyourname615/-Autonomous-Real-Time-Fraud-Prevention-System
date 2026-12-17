// Package detection contains the shared synthetic replay policy, never a live fraud policy.
package detection

import "lmps-secure/packages/contracts"

type Decision struct {
	contracts.Observation
	AmountPoints    int    `json:"amountPoints"`
	FrequencyPoints int    `json:"frequencyPoints"`
	Score           int    `json:"score"`
	Action          string `json:"action"`
}

// Assess requires positive amount/median and at least one authenticated attempt.
func Assess(o contracts.Observation) Decision {
	amount := int(min(10.0, float64(o.Amount)/float64(o.Median)) * 6)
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
