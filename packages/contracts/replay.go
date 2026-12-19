package contracts

import "time"

const MaxActivityCount = 1_000_000_000

type Transfer struct {
	Reference string    `json:"reference"`
	Time      time.Time `json:"time"`
	Sender    string    `json:"sender"`
	Receiver  string    `json:"receiver"`
	Amount    int64     `json:"amountLak"`
}

type Observation struct {
	Transfer
	Median   int64            `json:"medianLak"`
	Attempts int              `json:"attempts5m"`
	Signals  *VelocitySignals `json:"signals,omitempty"`
}

// VelocitySignals are additional synthetic analysis; they do not change the sample policy.
type VelocitySignals struct {
	Version              string `json:"version"`
	Attempts1m           int    `json:"attempts1m"`
	Attempts10m          int    `json:"attempts10m"`
	Attempts1h           int    `json:"attempts1h"`
	Attempts24h          int    `json:"attempts24h"`
	DistinctRecipients5m int    `json:"distinctRecipients5m"`
	AttemptAmount5m      string `json:"attemptAmount5mLak"`
}
