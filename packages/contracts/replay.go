package contracts

import "time"

type Transfer struct {
	Reference string    `json:"reference"`
	Time      time.Time `json:"time"`
	Sender    string    `json:"sender"`
	Receiver  string    `json:"receiver"`
	Amount    int64     `json:"amountLak"`
}

type Observation struct {
	Transfer
	Median   int64 `json:"medianLak"`
	Attempts int   `json:"attempts5m"`
}
