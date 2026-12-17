// Command fraud-gateway exposes read-only results for a local synthetic replay.
package main

import (
	"encoding/json"
	"lmps-secure/packages/contracts"
	"log"
	"net/http"
	"os"
	"time"
)

type decision struct {
	contracts.Observation
	AmountPoints    int    `json:"amountPoints"`
	FrequencyPoints int    `json:"frequencyPoints"`
	Score           int    `json:"score"`
	Action          string `json:"action"`
}

func assess(o contracts.Observation) decision {
	// Synthetic policy for testing. Scores are not calibrated probabilities.
	amount := int(min(10.0, float64(o.Amount)/float64(o.Median)) * 6)
	frequency := min(40, (o.Attempts-1)*14)
	score := amount + frequency
	action := "ALLOW"
	if score >= 80 {
		action = "BLOCK"
	} else if score >= 40 {
		action = "MONITOR"
	}
	return decision{o, amount, frequency, score, action}
}

func routes(rows []decision) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /v1/replay", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(rows)
	})
	return mux
}

func main() {
	data, err := os.ReadFile("artifacts/features.json")
	if err != nil {
		log.Fatal(err)
	}
	var input []contracts.Observation
	if err := json.Unmarshal(data, &input); err != nil {
		log.Fatal(err)
	}
	if len(input) == 0 {
		log.Fatal("empty replay")
	}
	rows := make([]decision, 0, len(input))
	for _, o := range input {
		if o.Median <= 0 || o.Amount <= 0 || o.Attempts < 1 {
			log.Fatal("invalid features")
		}
		rows = append(rows, assess(o))
	}
	s := http.Server{Addr: "127.0.0.1:18080", Handler: routes(rows), ReadHeaderTimeout: 5 * time.Second}
	log.Printf("Synthetic gateway on %s", s.Addr)
	log.Fatal(s.ListenAndServe())
}
