package observations

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const Wave3BacktestContract = "lmps-wave3-backtest-report-v1"

var wave3InquiryRe = regexp.MustCompile(`^(inquiry|inquiry_hist)(?:\.page-\d{4})?\.tsv$`)

type Wave3ResultCount struct {
	Code  string `json:"code"`
	Count int64  `json:"count"`
}

// Wave3BacktestReport reports Zero-PII burden and empirical telemetry for all 8 Wave 3 rules
// (Inquiry: R016, R046, R047, R048; Off-Path Graph: R041, R042, R044, C006) across 52.4M rows.
type Wave3BacktestReport struct {
	Contract                   string             `json:"contract"`
	RulesContract              string             `json:"rulesContract"`
	GeneratedAtUtc             time.Time          `json:"generatedAtUtc"`
	PolicyVersion              string             `json:"policyVersion"`
	PolicySHA256               string             `json:"policySha256"`
	PolicyPurpose              string             `json:"policyPurpose"`
	TotalDays                  int                `json:"totalDays"`
	DraftDays                  []string           `json:"draftDays"`
	HoldoutDays                []string           `json:"holdoutDays"`
	TotalTransfersEvaluated    int64              `json:"totalTransfersEvaluated"`
	TotalInquiriesEvaluated    int64              `json:"totalInquiriesEvaluated"`
	InquiryTransferRefMatches  int64              `json:"inquiryTransferRefMatches"`
	BankOutageSuppressions     int64              `json:"bankOutageSuppressions"`
	GraphEdgesIndexed          int64              `json:"graphEdgesIndexed"`
	GraphNodesIndexed          int                `json:"graphNodesIndexed"`
	GraphBidirectionalAccounts int                `json:"graphBidirectionalAccounts"`
	GraphSnapshotAgeSecMax     int64              `json:"graphSnapshotAgeSecondsMax"`
	TotalScore100Alerts        int64              `json:"totalScore100Alerts"`
	TotalCooldownSuppressed    int64              `json:"totalCooldownSuppressed"`
	Draft                      Wave1SplitMetrics  `json:"draft"`
	Holdout                    Wave1SplitMetrics  `json:"holdout"`
	DraftRuleSignalEpisodes    map[string]int     `json:"draftRuleSignalEpisodes"`
	HoldoutRuleSignalEpisodes  map[string]int     `json:"holdoutRuleSignalEpisodes"`
	Top15InquiryResultCodes    []Wave3ResultCount `json:"top15InquiryResultCodes"`
	Top5AlertEntityHubs        []Wave1HubShare    `json:"top5AlertEntityHubs"`
	AlertMode                  string             `json:"alertMode"`
	FraudAccuracy              string             `json:"fraudAccuracy"`
	ScoringEnabled             bool               `json:"scoringEnabled"`
	DispatchEnabled            bool               `json:"dispatchEnabled"`
	BlockingEnabled            bool               `json:"blockingEnabled"`
	ProductionReady            bool               `json:"productionReady"`
}

// multiFileTSVStream streams rows sequentially across sorted page TSV files in O(1) I/O memory.
type multiFileTSVStream struct {
	files   []string
	idx     int
	f       *os.File
	r       *csv.Reader
	col     map[string]int
	currPKs map[string]struct{}
	prevPKs map[string]struct{}
}

func newMultiFileTSVStream(files []string, prevPKs map[string]struct{}) *multiFileTSVStream {
	return &multiFileTSVStream{
		files:   files,
		currPKs: map[string]struct{}{},
		prevPKs: prevPKs,
	}
}

func (s *multiFileTSVStream) Close() {
	if s.f != nil {
		s.f.Close()
		s.f = nil
	}
}

func (s *multiFileTSVStream) get(rec []string, name string) string {
	if i, ok := s.col[name]; ok && i < len(rec) {
		return cleanTSV(rec[i])
	}
	return ""
}

func (s *multiFileTSVStream) nextRow() ([]string, bool, error) {
	for {
		if s.r == nil {
			if s.idx >= len(s.files) {
				return nil, false, nil
			}
			f, err := os.Open(s.files[s.idx])
			s.idx++
			if err != nil {
				return nil, false, failure("WAVE3_BACKTEST_FILE_UNAVAILABLE")
			}
			r := csv.NewReader(bufio.NewReaderSize(f, 256*1024))
			r.Comma = '\t'
			r.FieldsPerRecord = -1
			hdr, err := r.Read()
			if err != nil {
				f.Close()
				return nil, false, failure("WAVE3_BACKTEST_HEADER_INVALID")
			}
			col := make(map[string]int, len(hdr))
			for i, name := range hdr {
				col[name] = i
			}
			s.f = f
			s.r = r
			s.col = col
		}
		rec, err := s.r.Read()
		if err == io.EOF {
			s.f.Close()
			s.f = nil
			s.r = nil
			continue
		}
		if err != nil {
			s.Close()
			return nil, false, failure("WAVE3_BACKTEST_ROW_INVALID")
		}
		pk := s.get(rec, "id") + "|" + s.get(rec, "requesttime")
		if _, dup := s.currPKs[pk]; dup {
			continue
		}
		if _, dup := s.prevPKs[pk]; dup {
			continue
		}
		s.currPKs[pk] = struct{}{}
		return rec, true, nil
	}
}

func nextTransferEvent(s *multiFileTSVStream) (*Wave3TransferEvent, error) {
	for {
		rec, ok, err := s.nextRow()
		if err != nil || !ok {
			return nil, err
		}
		txTime, valid := parseLaoWallTime(s.get(rec, "txtime"))
		if !valid {
			continue
		}
		amtMinor, _ := ParseExactMinor(s.get(rec, "amount"))
		return &Wave3TransferEvent{
			Wave1Event: Wave1Event{
				SourceID:     s.get(rec, "id"),
				TxTime:       txTime,
				RequestTime:  s.get(rec, "requesttime"),
				FromMember:   s.get(rec, "frommember"),
				FromAccount:  s.get(rec, "fromaccount"),
				ToMember:     s.get(rec, "tomember"),
				ToAccount:    s.get(rec, "toaccount"),
				AmountMinor:  amtMinor,
				Currency:     s.get(rec, "ccy"),
				Result:       s.get(rec, "result"),
				QRType:       s.get(rec, "qrtype"),
				ShouldRevert: s.get(rec, "shouldrevert") == "1",
			},
			Reference:         s.get(rec, "reference"),
			OriginalReference: s.get(rec, "originalreference"),
		}, nil
	}
}

func nextInquiryEvent(s *multiFileTSVStream) (*Wave3InquiryEvent, error) {
	for {
		rec, ok, err := s.nextRow()
		if err != nil || !ok {
			return nil, err
		}
		txTime, valid := parseLaoWallTime(s.get(rec, "txtime"))
		if !valid {
			continue
		}
		return &Wave3InquiryEvent{
			SourceID:    s.get(rec, "id"),
			TxTime:      txTime,
			RequestTime: s.get(rec, "requesttime"),
			Reference:   s.get(rec, "reference"),
			FromMember:  s.get(rec, "frommember"),
			FromAccount: s.get(rec, "fromaccount"),
			ToMember:    s.get(rec, "tomember"),
			ToAccount:   s.get(rec, "toaccount"),
			Result:      s.get(rec, "result"),
			AccountCcy:  s.get(rec, "accountccy"),
			QRType:      s.get(rec, "qrtype"),
		}, nil
	}
}

// BacktestWave3TSV streams both inquiry and transfer TSV pages in exact chronological 2-way merge order
// per day, evaluating all 8 Wave 3 rules (Inquiry: R016/R046/R047/R048; Off-Path Graph: R041/R042/R044/C006).
// Output is strictly Zero-PII.
func BacktestWave3TSV(exportDir string, policyBytes []byte, draftDaysArg int, verifyHashes bool) (*Wave3BacktestReport, error) {
	policy, policySHA, err := ParseWave3Policy(policyBytes)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(exportDir)
	if err != nil {
		return nil, failure("WAVE3_BACKTEST_DIR_UNAVAILABLE")
	}
	var dates []string
	for _, e := range entries {
		if e.IsDir() && wave1DateDirRe.MatchString(e.Name()) {
			dates = append(dates, e.Name())
		}
	}
	sort.Strings(dates)
	if len(dates) == 0 || len(dates) > 60 {
		return nil, failure("WAVE3_BACKTEST_DATES_INVALID")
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

	eval := NewWave3Evaluator(policy)

	type splitAccum struct {
		tx       int64
		inq      int64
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
	inqResultCounts := map[string]int64{}
	prevTxPKs := map[string]struct{}{}
	prevInqPKs := map[string]struct{}{}
	sigLastEp := map[string]int64{}
	cdSec := int64(policy.EpisodeCooldownSeconds)
	var maxGraphAge int64

	recordDecision := func(acc *splitAccum, txDay string, ts int64, defaultEnt string, dec Wave3Decision) {
		if dec.GraphSnapshotAgeSeconds > maxGraphAge {
			maxGraphAge = dec.GraphSnapshotAgeSeconds
		}
		if len(dec.MatchedRules) > 0 {
			ent := dec.AlertEntityHash
			if ent == "" {
				ent = defaultEnt
			}
			for _, rid := range dec.MatchedRules {
				k := rid + "|" + ent
				if prev, ok := sigLastEp[k]; !ok || (ts-prev) >= cdSec {
					sigLastEp[k] = ts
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

	for _, dateStr := range dates {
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
					for _, tname := range []string{"transfer", "transfer_hist", "inquiry", "inquiry_hist"} {
						tm := dayMeta.Tables[tname]
						for i, pf := range tm.PageFiles {
							if i >= len(tm.PageSha256s) {
								return nil, failure("WAVE3_BACKTEST_SHA256_MISMATCH")
							}
							got, err := sha256Path(filepath.Join(ddir, pf))
							if err != nil || got != tm.PageSha256s[i] {
								return nil, failure("WAVE3_BACKTEST_SHA256_MISMATCH")
							}
						}
					}
				}
			}
		}

		files, err := os.ReadDir(ddir)
		if err != nil {
			return nil, failure("WAVE3_BACKTEST_DAY_UNAVAILABLE")
		}
		var txFiles, inqFiles []string
		for _, f := range files {
			if f.IsDir() {
				continue
			}
			if wave1TransferRe.MatchString(f.Name()) {
				txFiles = append(txFiles, filepath.Join(ddir, f.Name()))
			} else if wave3InquiryRe.MatchString(f.Name()) {
				inqFiles = append(inqFiles, filepath.Join(ddir, f.Name()))
			}
		}
		sort.Strings(txFiles)
		sort.Strings(inqFiles)

		txStream := newMultiFileTSVStream(txFiles, prevTxPKs)
		inqStream := newMultiFileTSVStream(inqFiles, prevInqPKs)

		tEv, err := nextTransferEvent(txStream)
		if err != nil {
			txStream.Close()
			inqStream.Close()
			return nil, err
		}
		iEv, err := nextInquiryEvent(inqStream)
		if err != nil {
			txStream.Close()
			inqStream.Close()
			return nil, err
		}

		var lastEpoch int64
		var lastPruneEpoch int64

		// Exact 2-way chronological merge: on equal timestamps, inquiry precedes transfer so R047 correlates accurately.
		for tEv != nil || iEv != nil {
			if iEv != nil && (tEv == nil || !iEv.TxTime.After(tEv.TxTime)) {
				ts := iEv.TxTime.Unix()
				if ts > lastEpoch {
					lastEpoch = ts
				}
				txDay := iEv.TxTime.Format("2006-01-02")
				var acc *splitAccum
				if draftSet[txDay] {
					acc = draftAcc
				} else if holdoutSet[txDay] {
					acc = holdAcc
				}
				rc := strings.TrimSpace(iEv.Result)
				if rc == "" {
					rc = "NULL"
				}
				// Bound stored distinct result labels to prevent memory growth from malformed dynamic messages.
				if len(rc) > 64 {
					rc = rc[:64]
				}
				if _, ok := inqResultCounts[rc]; ok || len(inqResultCounts) < 200 {
					inqResultCounts[rc]++
				}
				dec := eval.EvaluateInquiry(*iEv)
				if acc != nil {
					acc.inq++
					recordDecision(acc, txDay, ts, EntityHash(iEv.FromMember, iEv.FromAccount), dec)
				}
				iEv, err = nextInquiryEvent(inqStream)
				if err != nil {
					txStream.Close()
					inqStream.Close()
					return nil, err
				}
			} else {
				ts := tEv.TxTime.Unix()
				if ts > lastEpoch {
					lastEpoch = ts
				}
				txDay := tEv.TxTime.Format("2006-01-02")
				var acc *splitAccum
				if draftSet[txDay] {
					acc = draftAcc
				} else if holdoutSet[txDay] {
					acc = holdAcc
				}
				dec := eval.EvaluateTransfer(*tEv)
				if acc != nil {
					acc.tx++
					recordDecision(acc, txDay, ts, EntityHash(tEv.FromMember, tEv.FromAccount), dec)
				}
				tEv, err = nextTransferEvent(txStream)
				if err != nil {
					txStream.Close()
					inqStream.Close()
					return nil, err
				}
			}
			// Intra-day periodic prune every 30 minutes of event time keeps inqByRef & 5m maps small even on 1.1M-inquiry days.
			if lastEpoch > 0 && (lastPruneEpoch == 0 || lastEpoch-lastPruneEpoch >= 1800) {
				if lastPruneEpoch > 0 {
					eval.Prune(lastEpoch - 600)
				}
				lastPruneEpoch = lastEpoch
			}
		}

		txStream.Close()
		inqStream.Close()
		prevTxPKs = txStream.currPKs
		prevInqPKs = inqStream.currPKs

		// Run off-path daily dense-group detection (R044) at end of day.
		if lastEpoch > 0 {
			var dayAcc *splitAccum
			if draftSet[dateStr] {
				dayAcc = draftAcc
			} else if holdoutSet[dateStr] {
				dayAcc = holdAcc
			}
			r044Decs := eval.EvaluateDailyOffPathGraph(lastEpoch)
			if dayAcc != nil {
				for _, d := range r044Decs {
					recordDecision(dayAcc, dateStr, lastEpoch, d.AlertEntityHash, d)
				}
			}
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

	// Sort top 15 inquiry result codes (Zero-PII status strings).
	resList := make([]Wave3ResultCount, 0, len(inqResultCounts))
	for k, c := range inqResultCounts {
		resList = append(resList, Wave3ResultCount{Code: k, Count: c})
	}
	sort.Slice(resList, func(i, j int) bool {
		if resList[i].Count != resList[j].Count {
			return resList[i].Count > resList[j].Count
		}
		return resList[i].Code < resList[j].Code
	})
	if len(resList) > 15 {
		resList = resList[:15]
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

	biNodes := 0
	for _, role := range eval.graphNodeRoles {
		if role == 3 {
			biNodes++
		}
	}

	return &Wave3BacktestReport{
		Contract:                   Wave3BacktestContract,
		RulesContract:              Wave3RulesContract,
		GeneratedAtUtc:             time.Now().UTC(),
		PolicyVersion:              policy.Version,
		PolicySHA256:               policySHA,
		PolicyPurpose:              policy.Purpose,
		TotalDays:                  len(dates),
		DraftDays:                  draftDays,
		HoldoutDays:                holdoutDays,
		TotalTransfersEvaluated:    draftAcc.tx + holdAcc.tx,
		TotalInquiriesEvaluated:    draftAcc.inq + holdAcc.inq,
		InquiryTransferRefMatches:  eval.inqTransferRefMatches,
		BankOutageSuppressions:     eval.bankOutageSuppressions,
		GraphEdgesIndexed:          eval.graphEdgesIndexed,
		GraphNodesIndexed:          len(eval.graphNodeRoles),
		GraphBidirectionalAccounts: biNodes,
		GraphSnapshotAgeSecMax:     maxGraphAge,
		TotalScore100Alerts:        totalAlerts,
		TotalCooldownSuppressed:    draftAcc.suppr + holdAcc.suppr,
		Draft:                      buildSplit(draftDays, draftAcc),
		Holdout:                    buildSplit(holdoutDays, holdAcc),
		DraftRuleSignalEpisodes:    draftAcc.sigEps,
		HoldoutRuleSignalEpisodes:  holdAcc.sigEps,
		Top15InquiryResultCodes:    resList,
		Top5AlertEntityHubs:        top5,
		AlertMode:                  wave1AlertAction,
		FraudAccuracy:              "UNAVAILABLE_NO_LABELS",
		ScoringEnabled:             false,
		DispatchEnabled:            false,
		BlockingEnabled:            false,
		ProductionReady:            false,
	}, nil
}
