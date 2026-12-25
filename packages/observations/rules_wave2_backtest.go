package observations

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"time"
)

const Wave2BacktestContract = "lmps-wave2-backtest-report-v1"

// Wave2BacktestReport extends Wave1 metrics with per-rule individual signal episode counts
// across all 33 rules (Wave 1 + Wave 2) so every rule's real-world burden is visible even when score < 100.
type Wave2BacktestReport struct {
	Contract                   string            `json:"contract"`
	RulesContract              string            `json:"rulesContract"`
	GeneratedAtUtc             time.Time         `json:"generatedAtUtc"`
	PolicyVersion              string            `json:"policyVersion"`
	PolicySHA256               string            `json:"policySha256"`
	PolicyPurpose              string            `json:"policyPurpose"`
	TotalDays                  int               `json:"totalDays"`
	DraftDays                  []string          `json:"draftDays"`
	HoldoutDays                []string          `json:"holdoutDays"`
	FrozenBaselineSenders      int               `json:"frozenBaselineSenders"`
	FrozenBaselineReceivers    int               `json:"frozenBaselineReceivers"`
	TotalTransfersEvaluated    int64             `json:"totalTransfersEvaluated"`
	TotalScore100Alerts        int64             `json:"totalScore100Alerts"`
	TotalCooldownSuppressed    int64             `json:"totalCooldownSuppressed"`
	Draft                      Wave1SplitMetrics `json:"draft"`
	Holdout                    Wave1SplitMetrics `json:"holdout"`
	DraftRuleSignalEpisodes    map[string]int    `json:"draftRuleSignalEpisodes"`
	HoldoutRuleSignalEpisodes  map[string]int    `json:"holdoutRuleSignalEpisodes"`
	Top5AlertEntityHubs        []Wave1HubShare   `json:"top5AlertEntityHubs"`
	AlertMode                  string            `json:"alertMode"`
	FraudAccuracy              string            `json:"fraudAccuracy"`
	ScoringEnabled             bool              `json:"scoringEnabled"`
	DispatchEnabled            bool              `json:"dispatchEnabled"`
	BlockingEnabled            bool              `json:"blockingEnabled"`
	ProductionReady            bool              `json:"productionReady"`
}

// BacktestWave2TSV streams all 33 rules (Wave 1 + Wave 2) over an exported MariaDB TSV directory.
// Output is strictly Zero-PII.
func BacktestWave2TSV(exportDir string, policyBytes []byte, draftDaysArg int, verifyHashes bool) (*Wave2BacktestReport, error) {
	policy, policySHA, err := ParseWave2Policy(policyBytes)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(exportDir)
	if err != nil {
		return nil, failure("WAVE2_BACKTEST_DIR_UNAVAILABLE")
	}
	var dates []string
	for _, e := range entries {
		if e.IsDir() && wave1DateDirRe.MatchString(e.Name()) {
			dates = append(dates, e.Name())
		}
	}
	sort.Strings(dates)
	if len(dates) == 0 || len(dates) > 60 {
		return nil, failure("WAVE2_BACKTEST_DATES_INVALID")
	}

	draftN := draftDaysArg
	if draftN <= 0 {
		if len(dates) >= 28 {
			draftN = 21
		} else if len(dates) >= 2 {
			draftN = int(math.Round(float64(len(dates)) * 0.7))
		} else {
			draftN = 1
		}
	}
	if draftN > len(dates) {
		draftN = len(dates)
	}
	draftDays := dates[:draftN]
	holdoutDays := dates[draftN:]
	draftSet := map[string]bool{}
	holdoutSet := map[string]bool{}
	for _, d := range draftDays {
		draftSet[d] = true
	}
	for _, d := range holdoutDays {
		holdoutSet[d] = true
	}

	eval := NewWave2Evaluator(policy)
	frozenSenders, frozenReceivers := 0, 0

	type splitAccum struct {
		tx       int64
		alerts   int64
		suppr    int64
		ruleHits map[string]int
		reasHits map[string]int
		byDay    map[string]int
		entsDay  map[string]map[string]struct{}
		sigEps   map[string]int
	}
	newAccum := func() *splitAccum {
		return &splitAccum{
			ruleHits: map[string]int{},
			reasHits: map[string]int{},
			byDay:    map[string]int{},
			entsDay:  map[string]map[string]struct{}{},
			sigEps:   map[string]int{},
		}
	}
	draftAcc := newAccum()
	holdAcc := newAccum()
	entityAlertCounts := map[string]int{}
	prevDayKeys := map[string]struct{}{}
	sigLastEp := map[string]int64{} // "ruleID|entityHash" -> last episode epoch (15m)
	cdSec := int64(policy.Wave1.EpisodeCooldownSeconds)

	for _, dateStr := range dates {
		if holdoutSet[dateStr] && !eval.w1.baselineFrozen {
			frozenSenders, frozenReceivers = eval.FreezeBaseline()
		}
		ddir := filepath.Join(exportDir, dateStr)
		if verifyHashes {
			if dj, err := os.ReadFile(filepath.Join(ddir, "day.json")); err == nil {
				var dayMeta struct {
					Tables map[string]struct {
						PageFiles   []string `json:"pageFiles"`
						PageSha256s []string `json:"pageSha256s"`
					} `json:"tables"`
				}
				if json.Unmarshal(dj, &dayMeta) == nil {
					for _, tname := range []string{"transfer", "transfer_hist"} {
						tm := dayMeta.Tables[tname]
						for i, pf := range tm.PageFiles {
							if i >= len(tm.PageSha256s) {
								return nil, failure("WAVE2_BACKTEST_SHA256_MISMATCH")
							}
							got, err := sha256Path(filepath.Join(ddir, pf))
							if err != nil || got != tm.PageSha256s[i] {
								return nil, failure("WAVE2_BACKTEST_SHA256_MISMATCH")
							}
						}
					}
				}
			}
		}

		files, err := os.ReadDir(ddir)
		if err != nil {
			return nil, failure("WAVE2_BACKTEST_DAY_UNAVAILABLE")
		}
		var tsvFiles []string
		for _, f := range files {
			if !f.IsDir() && wave1TransferRe.MatchString(f.Name()) {
				tsvFiles = append(tsvFiles, filepath.Join(ddir, f.Name()))
			}
		}
		sort.Strings(tsvFiles)

		currDayKeys := map[string]struct{}{}
		isDraft := draftSet[dateStr]
		var lastEpoch int64

		for _, tf := range tsvFiles {
			f, err := os.Open(tf)
			if err != nil {
				return nil, failure("WAVE2_BACKTEST_FILE_UNAVAILABLE")
			}
			r := csv.NewReader(bufio.NewReaderSize(f, 256*1024))
			r.Comma = '\t'
			r.FieldsPerRecord = -1
			hdr, err := r.Read()
			if err != nil {
				f.Close()
				return nil, failure("WAVE2_BACKTEST_HEADER_INVALID")
			}
			col := make(map[string]int, len(hdr))
			for i, name := range hdr {
				col[name] = i
			}
			get := func(rec []string, name string) string {
				if idx, ok := col[name]; ok && idx < len(rec) {
					return cleanTSV(rec[idx])
				}
				return ""
			}
			for {
				rec, err := r.Read()
				if err == io.EOF {
					break
				}
				if err != nil {
					f.Close()
					return nil, failure("WAVE2_BACKTEST_ROW_INVALID")
				}
				idStr := get(rec, "id")
				reqStr := get(rec, "requesttime")
				pk := idStr + "|" + reqStr
				if _, dup := currDayKeys[pk]; dup {
					continue
				}
				if _, dup := prevDayKeys[pk]; dup {
					continue
				}
				currDayKeys[pk] = struct{}{}

				txTime, ok := parseLaoWallTime(get(rec, "txtime"))
				if !ok {
					continue
				}
				reqParsed, _ := parseLaoWallTime(reqStr)
				respParsed, _ := parseLaoWallTime(get(rec, "responsetime"))
				amtMinor, _ := ParseExactMinor(get(rec, "amount"))
				ev := Wave2Event{
					Wave1Event: Wave1Event{
						SourceID:     idStr,
						TxTime:       txTime,
						RequestTime:  reqStr,
						FromMember:   get(rec, "frommember"),
						FromAccount:  get(rec, "fromaccount"),
						ToMember:     get(rec, "tomember"),
						ToAccount:    get(rec, "toaccount"),
						AmountMinor:  amtMinor,
						Currency:     get(rec, "ccy"),
						Result:       get(rec, "result"),
						QRType:       get(rec, "qrtype"),
						ShouldRevert: get(rec, "shouldrevert") == "1",
					},
					RequestTimeParsed:  reqParsed,
					ResponseTimeParsed: respParsed,
				}
				lastEpoch = txTime.Unix()
				dec := eval.Evaluate(ev, isDraft)

				txDay := txTime.Format("2006-01-02")
				var acc *splitAccum
				if draftSet[txDay] {
					acc = draftAcc
				} else if holdoutSet[txDay] {
					acc = holdAcc
				} else {
					continue
				}
				acc.tx++
				if len(dec.MatchedRules) > 0 {
					ent := EntityHash(ev.FromMember, ev.FromAccount)
					for _, rid := range dec.MatchedRules {
						k := rid + "|" + ent
						if prev, ok := sigLastEp[k]; !ok || (lastEpoch-prev) >= cdSec {
							sigLastEp[k] = lastEpoch
							acc.sigEps[rid]++
						}
					}
				}
				if dec.CooldownSuppressed {
					acc.suppr++
				}
				if dec.AlertEligible {
					acc.alerts++
					acc.byDay[txDay]++
					if dec.AlertEntityHash != "" {
						if acc.entsDay[txDay] == nil {
							acc.entsDay[txDay] = map[string]struct{}{}
						}
						acc.entsDay[txDay][dec.AlertEntityHash] = struct{}{}
						entityAlertCounts[dec.AlertEntityHash]++
					}
					for _, rid := range dec.MatchedRules {
						acc.ruleHits[rid]++
					}
					for _, rc := range dec.ReasonCodes {
						acc.reasHits[rc]++
					}
				}
			}
			f.Close()
		}
		prevDayKeys = currDayKeys
		if lastEpoch > 0 {
			eval.Prune(lastEpoch - 3600)
			for k, ts := range sigLastEp {
				if ts < lastEpoch-cdSec {
					delete(sigLastEp, k)
				}
			}
		}
	}

	buildSplit := func(days []string, acc *splitAccum) Wave1SplitMetrics {
		m := Wave1SplitMetrics{
			Days:                 len(days),
			TransfersEvaluated:   acc.tx,
			Score100Alerts:       acc.alerts,
			CooldownSuppressed:   acc.suppr,
			RuleHitsInScore100:   acc.ruleHits,
			ReasonHitsInScore100: acc.reasHits,
			DailyScore100Alerts:  make(map[string]int, len(days)),
		}
		if len(days) == 0 {
			return m
		}
		totEnts := 0
		for _, d := range days {
			c := acc.byDay[d]
			m.DailyScore100Alerts[d] = c
			if c > m.MaxAlertsPerDay {
				m.MaxAlertsPerDay = c
			}
			totEnts += len(acc.entsDay[d])
		}
		m.MeanAlertsPerDay = math.Round(float64(acc.alerts)/float64(len(days))*100) / 100
		m.DistinctAlertEntitiesDay = math.Round(float64(totEnts)/float64(len(days))*100) / 100
		return m
	}

	type kv struct {
		h string
		c int
	}
	hubs := make([]kv, 0, len(entityAlertCounts))
	for h, c := range entityAlertCounts {
		hubs = append(hubs, kv{h: h, c: c})
	}
	sort.Slice(hubs, func(i, j int) bool {
		if hubs[i].c != hubs[j].c {
			return hubs[i].c > hubs[j].c
		}
		return hubs[i].h < hubs[j].h
	})
	totalAlerts := draftAcc.alerts + holdAcc.alerts
	top5 := make([]Wave1HubShare, 0, 5)
	for i := 0; i < len(hubs) && i < 5; i++ {
		pct := 0.0
		if totalAlerts > 0 {
			pct = math.Round(float64(hubs[i].c)*1000.0/float64(totalAlerts)) / 10.0
		}
		top5 = append(top5, Wave1HubShare{
			Rank:          i + 1,
			EntityHashPfx: hubs[i].h[:12],
			Alerts:        hubs[i].c,
			SharePct:      pct,
		})
	}

	return &Wave2BacktestReport{
		Contract:                  Wave2BacktestContract,
		RulesContract:             Wave2RulesContract,
		GeneratedAtUtc:            time.Now().UTC(),
		PolicyVersion:             policy.Wave1.Version,
		PolicySHA256:              policySHA,
		PolicyPurpose:             policy.Wave1.Purpose,
		TotalDays:                 len(dates),
		DraftDays:                 draftDays,
		HoldoutDays:               holdoutDays,
		FrozenBaselineSenders:     frozenSenders,
		FrozenBaselineReceivers:   frozenReceivers,
		TotalTransfersEvaluated:   draftAcc.tx + holdAcc.tx,
		TotalScore100Alerts:       totalAlerts,
		TotalCooldownSuppressed:   draftAcc.suppr + holdAcc.suppr,
		Draft:                     buildSplit(draftDays, draftAcc),
		Holdout:                   buildSplit(holdoutDays, holdAcc),
		DraftRuleSignalEpisodes:   draftAcc.sigEps,
		HoldoutRuleSignalEpisodes: holdAcc.sigEps,
		Top5AlertEntityHubs:       top5,
		AlertMode:                 wave1AlertAction,
		FraudAccuracy:             "UNAVAILABLE_NO_LABELS",
		ScoringEnabled:            false,
		DispatchEnabled:           false,
		BlockingEnabled:           false,
		ProductionReady:           false,
	}, nil
}
