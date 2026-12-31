// Command fraud-worker builds a point-in-time feature snapshot for a synthetic batch.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"os"
	"strings"
	"time"

	"lmps-secure/packages/contracts"
	velocity "lmps-secure/packages/features"
	"lmps-secure/packages/observations"
)

type batch struct {
	Profiles  map[string]int64     `json:"profiles"`
	Transfers []contracts.Transfer `json:"transfers"`
}

func features(b batch) ([]contracts.Observation, error) {
	seen := map[string]contracts.Transfer{}
	windows := map[string]*velocity.Window{}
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
			window = &velocity.Window{}
			windows[t.Sender] = window
		}
		signals, count, err := window.Add(t)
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
	sourceConfig := flag.String("observation-config", "", "explicit source-observation intake configuration")
	sourceAction := flag.String("observation-action", "check", "Core operational reads: query-core/query-portal (bounded JSON stdin), migrate-query, migrate-query-scope, configure-query; intake: check, migrate, configure, inspect-identifiers, inspect-mapping, inspect-current, inspect-source-readiness, run; read-only private capture: collect-sender-input/collect-sender-window (bounded private JSON stdin); offline private source analysis: profile-source-history, evaluate-sender-frequency, prepare-sender-policy (bounded JSON stdin); preparation: migrate-processing, configure-processing, check-processing, run-processing; normalization: migrate-normalization, configure-normalization, check-normalization; member activity: migrate-activity, configure-activity, check-activity, inspect-activity, inspect-activity-rules; durable evaluation: migrate-evaluation, configure-evaluation, check-evaluation, inspect-evaluations, recover-evaluation, run-evaluation; read-only review: review-core; signal cases: migrate-signal-cases, configure-signal-cases, check-signal-cases, list-signal-cases, inspect-signal-case, ack-signal-case, resolve-signal-case; shadow 41-rule engine: migrate-shadow-rules, configure-shadow-rules, check-shadow-rules, run-shadow-rules, list-shadow-alerts, list-shadow-observations, review-shadow-alert")
	config := flag.String("outbox-config", "", "run the synthetic notification worker using this configuration")
	supervised := flag.Bool("supervised-stdin", false, "drain the owned worker when its supervisor closes stdin")
	rules := flag.String("candidate-rules", "", "replay a signed synthetic candidate without database or dispatch access")
	ruleSignature := flag.String("candidate-signature", "", "candidate artifact signature")
	rulePublic := flag.String("candidate-public", "", "externally trusted Ed25519 public key")
	wave1Dir := flag.String("wave1-backtest-dir", "", "offline read-only Wave 1 backtest over an exported MariaDB TSV directory")
	wave1Policy := flag.String("wave1-policy", "", "JSON policy file for Wave 1 backtest (lmps-wave1-policy-v1)")
	wave1SkipHash := flag.Bool("wave1-skip-hash", false, "skip day.json SHA-256 verification during Wave 1/2/3 backtest")
	wave2Dir := flag.String("wave2-backtest-dir", "", "offline read-only Wave 1+2 (33 rules) backtest over an exported MariaDB TSV directory")
	wave2Policy := flag.String("wave2-policy", "", "JSON policy file for Wave 2 backtest (lmps-wave2-policy-v1)")
	wave3Dir := flag.String("wave3-backtest-dir", "", "offline read-only Wave 3 (8 inquiry + off-path graph rules) backtest over an exported MariaDB TSV directory")
	wave3Policy := flag.String("wave3-policy", "", "JSON policy file for Wave 3 backtest (lmps-wave3-policy-v1)")
	coreTraining := flag.Bool("core-training-replay", false, "fit and evaluate Core on a synthetic labeled batch from stdin")
	coreAlerts := flag.Bool("core-alert-replay", false, "compare two Isolation Forest artifacts on synthetic Wave 1+2 events from stdin; arguments: policy reference-model candidate-model")
	flag.Parse()
	if *coreAlerts {
		if flag.NFlag() != 1 || flag.NArg() != 3 {
			log.Fatal("core-alert-replay requires only policy, reference-model and candidate-model arguments")
		}
		report, err := observations.ReplayCoreAlerts(os.Stdin, flag.Arg(0), flag.Arg(1), flag.Arg(2))
		if err != nil {
			log.Fatal(err)
		}
		if err := json.NewEncoder(os.Stdout).Encode(report); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *coreTraining {
		if flag.NFlag() != 1 || flag.NArg() != 0 {
			log.Fatal("core-training-replay must be used alone")
		}
		report, err := observations.ReplayCoreTraining(os.Stdin)
		if err != nil {
			log.Fatal(err)
		}
		if err := json.NewEncoder(os.Stdout).Encode(report); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *wave3Dir != "" || *wave3Policy != "" {
		if *wave3Dir == "" || *wave3Policy == "" || *wave2Dir != "" || *wave2Policy != "" || *wave1Dir != "" || *wave1Policy != "" || *sourceConfig != "" || *config != "" || *supervised || *rules != "" || *ruleSignature != "" || *rulePublic != "" || flag.NArg() != 0 {
			log.Fatal("wave3 backtest requires both -wave3-backtest-dir and -wave3-policy with no other mode")
		}
		policyBytes, err := os.ReadFile(*wave3Policy)
		if err != nil {
			log.Fatal(err)
		}
		rep, err := observations.BacktestWave3TSV(*wave3Dir, policyBytes, 0, !*wave1SkipHash)
		if err != nil {
			log.Fatal(err)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *wave2Dir != "" || *wave2Policy != "" {
		if *wave2Dir == "" || *wave2Policy == "" || *wave1Dir != "" || *wave1Policy != "" || *sourceConfig != "" || *config != "" || *supervised || *rules != "" || *ruleSignature != "" || *rulePublic != "" || flag.NArg() != 0 {
			log.Fatal("wave2 backtest requires both -wave2-backtest-dir and -wave2-policy with no other mode")
		}
		policyBytes, err := os.ReadFile(*wave2Policy)
		if err != nil {
			log.Fatal(err)
		}
		rep, err := observations.BacktestWave2TSV(*wave2Dir, policyBytes, 0, !*wave1SkipHash)
		if err != nil {
			log.Fatal(err)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *wave1Dir != "" || *wave1Policy != "" {
		if *wave1Dir == "" || *wave1Policy == "" || *sourceConfig != "" || *config != "" || *supervised || *rules != "" || *ruleSignature != "" || *rulePublic != "" || flag.NArg() != 0 {
			log.Fatal("wave1 backtest requires both -wave1-backtest-dir and -wave1-policy with no other mode")
		}
		policyBytes, err := os.ReadFile(*wave1Policy)
		if err != nil {
			log.Fatal(err)
		}
		rep, err := observations.BacktestWave1TSV(*wave1Dir, policyBytes, 0, !*wave1SkipHash)
		if err != nil {
			log.Fatal(err)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *sourceConfig != "" {
		if *config != "" || *supervised || *rules != "" || *ruleSignature != "" || *rulePublic != "" || flag.NArg() != 0 {
			log.Fatal("observation intake cannot be combined with synthetic worker modes")
		}
		if err := observations.Execute(*sourceConfig, *sourceAction); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *sourceAction != "check" {
		log.Fatal("observation action requires an explicit configuration")
	}
	if environment := os.Getenv("LMPS_ENV"); environment != "" && environment != "local" && environment != "ci" {
		log.Fatal("Only local and CI synthetic environments are supported")
	}
	if *rules != "" || *ruleSignature != "" || *rulePublic != "" {
		if *config != "" || *supervised || *rules == "" || *ruleSignature == "" || *rulePublic == "" {
			log.Fatal("candidate replay requires three files and no outbox/supervisor mode")
		}
		if err := replayRules(*rules, *ruleSignature, *rulePublic); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *config != "" {
		if err := runOutbox(*config, *supervised); err != nil {
			log.Fatal(err)
		}
		return
	}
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
