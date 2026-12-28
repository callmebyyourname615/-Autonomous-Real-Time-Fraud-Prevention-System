package observations

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"sort"
	"strings"
)

// LoadSupervisedModel loads a promoted Phase 5 Active-Learning classifier (Zero-PII, mode 0600).
func LoadSupervisedModel(path string) (*CoreSupervisedModel, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	var m CoreSupervisedModel
	if err := json.NewDecoder(gz).Decode(&m); err != nil {
		return nil, err
	}
	if m.Contract != CoreSupervisedContract {
		return nil, failure("CORE_SUPERVISED_CONTRACT_INVALID")
	}
	return &m, nil
}

type timedRevEvt struct {
	ts     int64
	lak    int64
	member string
}

type timedSyncIn struct {
	ts     int64
	sender string
	member string
	lak    int64
}

type timedOutRec struct {
	ts     int64
	recv   string
	member string
	lak    int64
}

// TacticalEnsembleDetector adds high-precision tactical fraud detectors + 5-Brain Meta-Ensemble Fusion:
//   - A005: 5-Brain Multi-Signal Convergence (Rules + FingerprintV2 + IForest-256 + Supervised Active-Learning + GraphRisk)
//   - A006: Reversal / Bounce Abuse Storm (>= 4 reversals >= 20M LAK in 30m, with destination-bank outage guard)
//   - A007: Synchronized Multi-Bank Strike (>= 4 distinct senders across >= 2 banks hitting 1 receiver in 3 minutes >= 30M LAK)
//   - A008: Rapid Account-Drain Cash-Out (15m outflow >= 10x sender p95 AND >= 3 distinct recipients AND >= 50M LAK)
type TacticalEnsembleDetector struct {
	sRev30m    map[string][]timedRevEvt
	bankRev60s map[string][]timedKey // destination-bank outage circuit breaker for reversals
	bankRevCnt map[string]map[string]int
	rSync3m    map[string][]timedSyncIn
	sDrain15m  map[string][]timedOutRec
}

func NewTacticalEnsembleDetector() *TacticalEnsembleDetector {
	return &TacticalEnsembleDetector{
		sRev30m:    map[string][]timedRevEvt{},
		bankRev60s: map[string][]timedKey{},
		bankRevCnt: map[string]map[string]int{},
		rSync3m:    map[string][]timedSyncIn{},
		sDrain15m:  map[string][]timedOutRec{},
	}
}

func (t *TacticalEnsembleDetector) Prune(cutoffEpoch int64) {
	if t == nil {
		return
	}
	cut30 := cutoffEpoch - 1800
	cut15 := cutoffEpoch - 900
	cut3 := cutoffEpoch - 180
	for k, q := range t.sRev30m {
		if len(q) == 0 || q[len(q)-1].ts < cut30 {
			delete(t.sRev30m, k)
		}
	}
	for k, q := range t.bankRev60s {
		if len(q) == 0 || q[len(q)-1].ts < cutoffEpoch-60 {
			delete(t.bankRev60s, k)
			delete(t.bankRevCnt, k)
		}
	}
	for k, q := range t.rSync3m {
		if len(q) == 0 || q[len(q)-1].ts < cut3 {
			delete(t.rSync3m, k)
		}
	}
	for k, q := range t.sDrain15m {
		if len(q) == 0 || q[len(q)-1].ts < cut15 {
			delete(t.sDrain15m, k)
		}
	}
}

// EvaluateTacticalAndFusion evaluates A006 (Reversal Storm), A007 (3-Min Synchronized Multi-Bank Strike),
// A008 (Rapid Account-Drain), and A005 (5-Brain Ensemble Meta-Fusion with Supervised Active-Learning).
func (e *Wave2Evaluator) EvaluateTacticalAndFusion(
	td *TacticalEnsembleDetector,
	sup *CoreSupervisedModel,
	graph *CoreGraphRiskModel,
	ev Wave1Event,
	snap FeatureSnapshotRecord,
	behavScore int,
	iforestScore int,
	dec Wave1Decision,
) (Wave1Decision, int) {
	if td == nil {
		return dec, 0
	}
	ccy := strings.ToUpper(strings.TrimSpace(ev.Currency))
	ts := ev.TxTime.In(wave1LaoZone).Unix()
	lak := ev.AmountMinor / 100
	isSuccess := ev.Result == "OK" && !ev.ShouldRevert

	var sHash, rHash string
	if ev.FromMember != "" && ev.FromAccount != "" {
		sHash = EntityHash(ev.FromMember, ev.FromAccount)
	}
	if ev.ToMember != "" && ev.ToAccount != "" {
		rHash = EntityHash(ev.ToMember, ev.ToAccount)
	}
	sAllowed := sHash != "" && e.w1.allowSenders[sHash]
	rAllowed := rHash != "" && e.w1.allowReceivers[rHash]

	matchedSet := map[string]bool{}
	for _, id := range dec.MatchedRules {
		matchedSet[id] = true
	}
	reasons := append([]string{}, dec.ReasonCodes...)
	score := dec.Score
	changed := false
	addRule := func(id, reason string, pts int) {
		if !matchedSet[id] {
			matchedSet[id] = true
			score += pts
			changed = true
		}
		if reason != "" {
			reasons = append(reasons, reason)
		}
	}

	// --- 1) A006: Reversal / Refund Bounce Storm (with destination-bank outage circuit breaker) ---
	if ev.ShouldRevert && ccy == "LAK" && lak >= 1_000_000 && sHash != "" {
		// Destination-bank outage guard: if >= 6 distinct senders revert against same destination bank in 60s -> infra outage, suppress!
		bankOutage := false
		if ev.ToMember != "" {
			td.bankRev60s[ev.ToMember], td.bankRevCnt[ev.ToMember] = appendWindowKey(
				td.bankRev60s[ev.ToMember], td.bankRevCnt[ev.ToMember], ts, sHash, 60,
			)
			if len(td.bankRevCnt[ev.ToMember]) >= 6 {
				bankOutage = true
			}
		}
		if !bankOutage && !sAllowed {
			q := append(td.sRev30m[sHash], timedRevEvt{ts: ts, lak: lak, member: ev.ToMember})
			cut := ts - 1800
			i := 0
			for i < len(q) && q[i].ts < cut {
				i++
			}
			if i > 0 {
				q = q[i:]
			}
			td.sRev30m[sHash] = q

			var sumRev int64
			banks := map[string]struct{}{}
			for _, item := range q {
				sumRev += item.lak
				if item.member != "" {
					banks[item.member] = struct{}{}
				}
			}
			if len(q) >= 4 && sumRev >= 20_000_000 {
				pts := 60
				if len(q) >= 6 || sumRev >= 80_000_000 || len(banks) >= 2 {
					pts = 100
				}
				addRule("A006", "A006_REVERSAL_BOUNCE_STORM_30M", pts)
				reasons = append(reasons,
					fmt.Sprintf("FACT:REV_CNT=%d", len(q)),
					fmt.Sprintf("FACT:REV_LAK=%d", sumRev),
				)
				if len(banks) > 0 {
					reasons = append(reasons, "FACT:REV_BANKS="+joinSortedLimited(banks, 6))
				}
			}
		}
	}

	// --- 2) A007: Synchronized Multi-Bank Strike (3-minute micro-burst: >=4 senders across >=2 banks hitting 1 P2P receiver >= 30M LAK) ---
	isP2P := ev.QRType == "" || ev.QRType == `\N`
	if isSuccess && isP2P && ccy == "LAK" && lak >= 1_000_000 && rHash != "" && sHash != "" && !rAllowed {
		q := append(td.rSync3m[rHash], timedSyncIn{ts: ts, sender: sHash, member: ev.FromMember, lak: lak})
		cut := ts - 180
		i := 0
		for i < len(q) && q[i].ts < cut {
			i++
		}
		if i > 0 {
			q = q[i:]
		}
		td.rSync3m[rHash] = q

		senders := map[string]struct{}{}
		banks := map[string]int{}
		var sum3m int64
		for _, item := range q {
			senders[item.sender] = struct{}{}
			if item.member != "" {
				banks[item.member]++
			}
			sum3m += item.lak
		}
		if len(senders) >= 4 && len(banks) >= 2 && sum3m >= 30_000_000 {
			pts := 80
			if len(senders) >= 6 || len(banks) >= 3 || sum3m >= 80_000_000 {
				pts = 100
			}
			addRule("A007", "A007_SYNCHRONIZED_MULTI_BANK_STRIKE_3M", pts)
			reasons = append(reasons,
				fmt.Sprintf("FACT:SYNC_SEND=%d", len(senders)),
				fmt.Sprintf("FACT:SYNC_TX=%d", len(q)),
				fmt.Sprintf("FACT:SYNC_LAK=%d", sum3m),
				"FACT:SYNC_BANKS="+joinSortedCountMap(banks, 6),
			)
		}
	}

	// --- 3) A008: Rapid Account-Drain Cash-Out (15m total >= 10x sender p95 AND >= 3 distinct recipients AND >= 50M LAK) ---
	if isSuccess && ccy == "LAK" && lak > 0 && sHash != "" && rHash != "" && !sAllowed {
		q := append(td.sDrain15m[sHash], timedOutRec{ts: ts, recv: rHash, member: ev.ToMember, lak: lak})
		cut := ts - 900
		i := 0
		for i < len(q) && q[i].ts < cut {
			i++
		}
		if i > 0 {
			q = q[i:]
		}
		td.sDrain15m[sHash] = q

		var p95Lak int64
		if e.fpV2 != nil && e.fpV2.SenderP95[sHash] > 0 {
			p95Lak = e.fpV2.SenderP95[sHash] / 100
		}
		if p95Lak > 0 && len(q) >= 3 {
			recvs := map[string]struct{}{}
			banks := map[string]struct{}{}
			var sum15 int64
			for _, item := range q {
				recvs[item.recv] = struct{}{}
				if item.member != "" {
					banks[item.member] = struct{}{}
				}
				sum15 += item.lak
			}
			if len(recvs) >= 3 && sum15 >= 50_000_000 && sum15 >= p95Lak*10 {
				ratio := int(sum15 / p95Lak)
				pts := 80
				if len(recvs) >= 4 || ratio >= 20 || sum15 >= 150_000_000 {
					pts = 100
				}
				addRule("A008", "A008_RAPID_ACCOUNT_DRAIN_15M", pts)
				reasons = append(reasons,
					fmt.Sprintf("FACT:DRAIN_LAK=%d", sum15),
					fmt.Sprintf("FACT:DRAIN_RECV=%d", len(recvs)),
					fmt.Sprintf("FACT:DRAIN_RATIO=%d", ratio),
					"FACT:DRAIN_BANKS="+joinSortedLimited(banks, 6),
				)
			}
		}
	}

	// --- 4) A005: 5-Brain Ensemble Meta-Risk Fusion (Rules + FingerprintV2 + IForest-256 + Supervised Active-Learning + GraphRisk) ---
	supScore := 0
	if sup != nil && sup.Promoted {
		prob := sup.PredictProbVec(extractIForestVector(snap))
		supScore = int(math.Round(prob * 100.0))
	}
	graphReady := graph != nil && (graph.SeedCount > 0 || len(graph.RiskyNodes) > 0)
	graphScore := 0
	if graphReady {
		if n, ok := graph.Lookup(sHash); ok {
			graphScore = int(math.Round(n.RiskScore * 100.0))
		}
		if n, ok := graph.Lookup(rHash); ok {
			if gs := int(math.Round(n.RiskScore * 100.0)); gs > graphScore {
				graphScore = gs
			}
		}
	}

	episodeExposure := lak
	if snap.Outflow60mLak > episodeExposure {
		episodeExposure = snap.Outflow60mLak
	}
	if !sAllowed && ccy == "LAK" && episodeExposure >= 10_000_000 {
		baseScore := snap.RuleScore
		brains := []int{baseScore, behavScore, iforestScore, supScore, graphScore}
		agreeing := 0
		for _, b := range brains {
			if b >= 55 {
				agreeing++
			}
		}
		// Normalized Weighted Meta-Risk Score across active brains (prevents unpromoted/empty brains from diluting score)
		wSum := 0.35*float64(baseScore) + 0.28*float64(behavScore)
		wDen := 0.63
		if iforestScore >= 0 {
			wSum += 0.27 * float64(iforestScore)
			wDen += 0.27
		}
		if sup != nil && sup.Promoted {
			wSum += 0.25 * float64(supScore)
			wDen += 0.25
		}
		if graphReady {
			wSum += 0.15 * float64(graphScore)
			wDen += 0.15
		}
		metaScore := int(math.Round(wSum / wDen))
		if agreeing >= 3 && metaScore >= 72 {
			addRule("A005", "A005_MULTI_SIGNAL_CONVERGENCE", 100)
			reasons = append(reasons,
				fmt.Sprintf("FACT:FUSION_BRAINS=%d", agreeing),
				fmt.Sprintf("FACT:FUSION_SCORE=%d", metaScore),
			)
		} else if supScore >= 92 && baseScore >= 50 {
			addRule("A005", "A005_ACTIVE_LEARNING_PATTERN_RISK", 50)
			reasons = append(reasons, fmt.Sprintf("FACT:SUP_CONF=%d", supScore))
		}
	}

	if !changed {
		return dec, supScore
	}
	if score > 100 {
		score = 100
	}
	dec.Score = score
	dec.MatchedRules = make([]string, 0, len(matchedSet))
	for id := range matchedSet {
		dec.MatchedRules = append(dec.MatchedRules, id)
	}
	sort.Strings(dec.MatchedRules)
	dec.ReasonCodes = reasons

	if score == 100 && !dec.AlertEligible && !dec.CooldownSuppressed {
		alertEntity := sHash
		if matchedSet["A007"] && !matchedSet["A006"] && !matchedSet["A008"] && rHash != "" {
			alertEntity = rHash
		}
		if alertEntity == "" {
			alertEntity = rHash
		}
		cdKey := "TAC|" + alertEntity
		if prev, ok := e.lastAlertEpoch[cdKey]; ok && (ts-prev) < int64(e.policy.Wave1.EpisodeCooldownSeconds) {
			dec.CooldownSuppressed = true
		} else {
			e.lastAlertEpoch[cdKey] = ts
			dec.AlertEntityHash = alertEntity
			dec.AlertEligible = true
			dec.AlertAction = wave1AlertAction
		}
	}
	return dec, supScore
}
