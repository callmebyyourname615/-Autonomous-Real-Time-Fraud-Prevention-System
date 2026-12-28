package observations

import (
	"bufio"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	CoreFingerprintV2Contract = "lmps-core-fingerprint-v2"
	CoreFeatureSnapContract   = "lmps-feature-snapshot-v1"
	MerchantCandidateContract = "lmps-merchant-candidates-v1"
	maxCorridorsPerSender     = 16
	maxMerchantCandidates     = 50
)

// BehavioralFingerprintV2 extends Wave2BaselineSnapshot with per-account 24h clock histograms,
// p95 amount quantiles, known cross-bank corridors, night-owl counts, and merchant-hub profiling.
type BehavioralFingerprintV2 struct {
	SenderP95        map[string]int64    `json:"senderP95,omitempty"`
	SenderHourMask   map[string]uint32   `json:"senderHourMask,omitempty"`
	SenderNightCount map[string]int      `json:"senderNightCount,omitempty"`
	SenderCorridors  map[string][]string `json:"senderCorridors,omitempty"`
	RecvDaytimePct   map[string]int      `json:"recvDaytimePct,omitempty"`
	RecvMemberByHash map[string]string   `json:"recvMemberByHash,omitempty"`
	// Runtime O(1) mirrors (not serialized directly)
	corridorSet map[string]map[string]struct{}
	// Online accumulators for merchant daytime ratio & night counts
	recvDayCount   map[string]int
	recvTotalCount map[string]int
}

func newBehavioralFingerprintV2() *BehavioralFingerprintV2 {
	return &BehavioralFingerprintV2{
		SenderP95:        map[string]int64{},
		SenderHourMask:   map[string]uint32{},
		SenderNightCount: map[string]int{},
		SenderCorridors:  map[string][]string{},
		RecvDaytimePct:   map[string]int{},
		RecvMemberByHash: map[string]string{},
		corridorSet:      map[string]map[string]struct{}{},
		recvDayCount:     map[string]int{},
		recvTotalCount:   map[string]int{},
	}
}

func (fp *BehavioralFingerprintV2) ensureRuntimeMaps() {
	if fp.SenderP95 == nil {
		fp.SenderP95 = map[string]int64{}
	}
	if fp.SenderHourMask == nil {
		fp.SenderHourMask = map[string]uint32{}
	}
	if fp.SenderNightCount == nil {
		fp.SenderNightCount = map[string]int{}
	}
	if fp.SenderCorridors == nil {
		fp.SenderCorridors = map[string][]string{}
	}
	if fp.RecvDaytimePct == nil {
		fp.RecvDaytimePct = map[string]int{}
	}
	if fp.RecvMemberByHash == nil {
		fp.RecvMemberByHash = map[string]string{}
	}
	if fp.corridorSet == nil {
		fp.corridorSet = make(map[string]map[string]struct{}, len(fp.SenderCorridors))
		for k, list := range fp.SenderCorridors {
			m := make(map[string]struct{}, len(list))
			for _, c := range list {
				m[c] = struct{}{}
			}
			fp.corridorSet[k] = m
		}
	}
	if fp.recvDayCount == nil {
		fp.recvDayCount = map[string]int{}
	}
	if fp.recvTotalCount == nil {
		fp.recvTotalCount = map[string]int{}
	}
}

func reservoirP95(vals []int64) int64 {
	if len(vals) == 0 {
		return 0
	}
	cp := make([]int64, len(vals))
	copy(cp, vals)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	idx := int(math.Ceil(0.95*float64(len(cp)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(cp) {
		idx = len(cp) - 1
	}
	return cp[idx]
}

func countBits24(mask uint32) int {
	c := 0
	for h := 0; h < 24; h++ {
		if (mask & (1 << uint(h))) != 0 {
			c++
		}
	}
	return c
}

func isNearHourActive(mask uint32, hour int) bool {
	if mask == 0 {
		return true
	}
	prev := (hour + 23) % 24
	next := (hour + 1) % 24
	return (mask&(1<<uint(hour))) != 0 || (mask&(1<<uint(prev))) != 0 || (mask&(1<<uint(next))) != 0
}

// RecordEvent updates BehavioralFingerprintV2 strictly AFTER evaluation (zero leakage).
func (fp *BehavioralFingerprintV2) RecordEvent(ev Wave1Event, sHash, rHash string, senderReservoir []int64) {
	if fp == nil {
		return
	}
	fp.ensureRuntimeMaps()
	txLao := ev.TxTime.In(wave1LaoZone)
	hour := txLao.Hour()
	isNight := hour >= 0 && hour < 5
	isDaytime := hour >= 6 && hour < 22

	if sHash != "" {
		if len(fp.SenderHourMask) < maxBaselineAccounts || fp.SenderHourMask[sHash] != 0 {
			fp.SenderHourMask[sHash] |= (1 << uint(hour))
		}
		if isNight && (len(fp.SenderNightCount) < maxBaselineAccounts || fp.SenderNightCount[sHash] > 0) {
			fp.SenderNightCount[sHash]++
		}
		if ev.ToMember != "" && (len(fp.corridorSet) < maxBaselineAccounts || fp.corridorSet[sHash] != nil) {
			cm := fp.corridorSet[sHash]
			if cm == nil {
				cm = map[string]struct{}{}
				fp.corridorSet[sHash] = cm
			}
			if len(cm) < maxCorridorsPerSender {
				cm[ev.ToMember] = struct{}{}
			}
		}
		if len(senderReservoir) >= 3 {
			if p95 := reservoirP95(senderReservoir); p95 > 0 {
				if len(fp.SenderP95) < maxBaselineAccounts || fp.SenderP95[sHash] > 0 {
					fp.SenderP95[sHash] = p95
				}
			}
		}
	}

	if rHash != "" && ev.Result == "OK" && !ev.ShouldRevert {
		if len(fp.recvTotalCount) < maxBaselineAccounts || fp.recvTotalCount[rHash] > 0 {
			fp.recvTotalCount[rHash]++
			if isDaytime {
				fp.recvDayCount[rHash]++
			}
			tot := fp.recvTotalCount[rHash]
			if tot >= 5 {
				fp.RecvDaytimePct[rHash] = (fp.recvDayCount[rHash] * 100) / tot
			}
			if ev.ToMember != "" && fp.RecvMemberByHash[rHash] == "" {
				fp.RecvMemberByHash[rHash] = ev.ToMember
			}
		}
	}
}

// ExportCopy produces a bounded serializable copy of BehavioralFingerprintV2.
func (fp *BehavioralFingerprintV2) ExportCopy() *BehavioralFingerprintV2 {
	if fp == nil {
		return nil
	}
	fp.ensureRuntimeMaps()
	out := &BehavioralFingerprintV2{
		SenderP95:        make(map[string]int64, len(fp.SenderP95)),
		SenderHourMask:   make(map[string]uint32, len(fp.SenderHourMask)),
		SenderNightCount: make(map[string]int, len(fp.SenderNightCount)),
		SenderCorridors:  make(map[string][]string, len(fp.corridorSet)),
		RecvDaytimePct:   make(map[string]int, len(fp.RecvDaytimePct)),
		RecvMemberByHash: make(map[string]string, len(fp.RecvMemberByHash)),
	}
	for k, v := range fp.SenderP95 {
		if len(out.SenderP95) >= maxBaselineAccounts {
			break
		}
		out.SenderP95[k] = v
	}
	for k, v := range fp.SenderHourMask {
		if len(out.SenderHourMask) >= maxBaselineAccounts {
			break
		}
		out.SenderHourMask[k] = v
	}
	for k, v := range fp.SenderNightCount {
		if len(out.SenderNightCount) >= maxBaselineAccounts {
			break
		}
		out.SenderNightCount[k] = v
	}
	for k, cm := range fp.corridorSet {
		if len(out.SenderCorridors) >= maxBaselineAccounts {
			break
		}
		if len(cm) == 0 {
			continue
		}
		list := make([]string, 0, len(cm))
		for c := range cm {
			list = append(list, c)
		}
		sort.Strings(list)
		out.SenderCorridors[k] = list
	}
	for k, v := range fp.RecvDaytimePct {
		if len(out.RecvDaytimePct) >= maxBaselineAccounts {
			break
		}
		out.RecvDaytimePct[k] = v
	}
	for k, v := range fp.RecvMemberByHash {
		if len(out.RecvMemberByHash) >= maxBaselineAccounts {
			break
		}
		out.RecvMemberByHash[k] = v
	}
	return out
}

// ComputeSmartBotCV returns the coefficient of variation (stddev/mean) and mean gap of the last N gaps.
// Detects jittered bots that evade fixed <=1s R018 jitter (e.g. 8s, 10s, 9s, 11s -> CV ~ 0.11).
func ComputeSmartBotCV(timestamps []int64, minConsecutive int) (cv float64, meanGap float64, ok bool) {
	if len(timestamps) < minConsecutive || minConsecutive < 4 {
		return 0, 0, false
	}
	tail := timestamps[len(timestamps)-minConsecutive:]
	n := len(tail) - 1
	gaps := make([]float64, n)
	sum := 0.0
	for i := 0; i < n; i++ {
		g := float64(tail[i+1] - tail[i])
		if g < 1 {
			return 0, 0, false
		}
		gaps[i] = g
		sum += g
	}
	mean := sum / float64(n)
	if mean < 2.0 || mean > 45.0 {
		return 0, mean, false
	}
	varSq := 0.0
	for _, g := range gaps {
		d := g - mean
		varSq += d * d
	}
	std := math.Sqrt(varSq / float64(n))
	return std / mean, mean, true
}

// BehavioralAnomalyResult holds the pure-Go multi-dimensional behavioral anomaly score (0-100)
// and structured feature vector for Zero-PII Point-in-Time ML snapshots.
type BehavioralAnomalyResult struct {
	AnomalyScore     int
	NightOwlDampened bool
	SmartBotDetected bool
	Reasons          []string
	Snapshot         FeatureSnapshotRecord
}

// FeatureSnapshotRecord is a strictly Zero-PII Point-in-Time feature vector ready for ClickHouse / ML training.
type FeatureSnapshotRecord struct {
	PopulationSample bool    `json:"populationSample,omitempty"`
	FeatureMethod    string  `json:"featureMethod,omitempty"`
	Contract         string  `json:"contract"`
	CapturedAtUtc    string  `json:"capturedAtUtc"`
	SourceID         int64   `json:"sourceId"`
	TxTimeLao        string  `json:"txTimeLao"`
	FromMember       string  `json:"fromMember"`
	ToMember         string  `json:"toMember"`
	SenderPrefix12   string  `json:"senderPrefix12"`
	ReceiverPrefix12 string  `json:"receiverPrefix12"`
	Currency         string  `json:"currency"`
	AmountMinor      int64   `json:"amountMinor"`
	LogAmountLak     float64 `json:"logAmountLak"`
	IsP2P            int     `json:"isP2p"`
	IsSuccess        int     `json:"isSuccess"`
	HourLao          int     `json:"hourLao"`
	IsNightHour      int     `json:"isNightHour"`
	// Velocity & Fan-out/Fan-in features
	TxCnt60s         int     `json:"txCnt60s"`
	TxCnt300s        int     `json:"txCnt300s"`
	TxCnt3600s       int     `json:"txCnt3600s"`
	AmtSum300sLak    int64   `json:"amtSum300sLak"`
	DistinctRecv5m   int     `json:"distinctRecv5m"`
	DistinctSend60m  int     `json:"distinctSend60m"`
	DistinctBanks60m int     `json:"distinctBanks60m"`
	Inflow60mLak     int64   `json:"inflow60mLak"`
	Outflow60mLak    int64   `json:"outflow60mLak"`
	OutflowRatio60m  float64 `json:"outflowRatio60m"`
	AbuseFails5m     int     `json:"abuseFails5m"`
	BotCadenceCV     float64 `json:"botCadenceCv"`
	// Behavioral Fingerprint v2 features
	SenderHasBaseline int     `json:"senderHasBaseline"`
	AmtVsP50Ratio     float64 `json:"amtVsP50Ratio"`
	AmtVsP95Ratio     float64 `json:"amtVsP95Ratio"`
	IsNewRecipient    int     `json:"isNewRecipient"`
	IsNewCorridor     int     `json:"isNewCorridor"`
	IsUnusualHour     int     `json:"isUnusualHour"`
	SenderNightHist   int     `json:"senderNightHist"`
	SenderActiveHours int     `json:"senderActiveHours"`
	RecvReceiveOnly   int     `json:"recvReceiveOnly"`
	DaysSinceLastSeen float64 `json:"daysSinceLastSeen"`
	// Outcomes & Labels (unlabeled = -1; later joined with Portal #alerts/#cases/#labels)
	RuleScore     int      `json:"ruleScore"`
	AnomalyScore  int      `json:"anomalyScore"`
	AlertEligible int      `json:"alertEligible"`
	MatchedRules  []string `json:"matchedRules"`
	SampleReason  string   `json:"sampleReason"` // "ALERT" | "ELEVATED" | "NORMAL_1PCT"
}

// EvaluateBehavioralV2 scores multi-dimensional behavioral anomalies (0-100), checks Smart Bot Entropy,
// applies Night-Owl dampening for genuine night businesses, and builds the Point-in-Time Feature Snapshot.
func (e *Wave2Evaluator) EvaluateBehavioralV2(fp *BehavioralFingerprintV2, ev Wave1Event, dec Wave1Decision, sourceID int64, txTimeStr string) (Wave1Decision, BehavioralAnomalyResult) {
	txLao := ev.TxTime.In(wave1LaoZone)
	ts := txLao.Unix()
	hour := txLao.Hour()
	ccy := strings.ToUpper(strings.TrimSpace(ev.Currency))
	isP2P := ev.QRType == "" || ev.QRType == `\N`
	isSuccess := ev.Result == "OK" && !ev.ShouldRevert

	var sHash, rHash string
	if ev.FromMember != "" && ev.FromAccount != "" {
		sHash = EntityHash(ev.FromMember, ev.FromAccount)
	}
	if ev.ToMember != "" && ev.ToAccount != "" {
		rHash = EntityHash(ev.ToMember, ev.ToAccount)
	}
	sPref, rPref := "", ""
	if len(sHash) >= 12 {
		sPref = sHash[:12]
	}
	if len(rHash) >= 12 {
		rPref = rHash[:12]
	}

	amtLak := float64(ev.AmountMinor) / 100.0
	logAmt := 0.0
	if amtLak > 0 {
		logAmt = math.Log10(amtLak + 1.0)
	}

	snap := FeatureSnapshotRecord{
		Contract:         CoreFeatureSnapContract,
		CapturedAtUtc:    time.Now().UTC().Format(time.RFC3339),
		SourceID:         sourceID,
		TxTimeLao:        txTimeStr,
		FromMember:       ev.FromMember,
		ToMember:         ev.ToMember,
		SenderPrefix12:   sPref,
		ReceiverPrefix12: rPref,
		Currency:         ccy,
		AmountMinor:      ev.AmountMinor,
		LogAmountLak:     math.Round(logAmt*1000) / 1000,
		HourLao:          hour,
		RuleScore:        dec.Score,
		MatchedRules:     dec.MatchedRules,
	}
	if isP2P {
		snap.IsP2P = 1
	}
	if isSuccess {
		snap.IsSuccess = 1
	}
	if hour >= 0 && hour < 5 {
		snap.IsNightHour = 1
	}
	if dec.AlertEligible {
		snap.AlertEligible = 1
	}

	// Pull live sliding window features already maintained by Wave1+Wave2 evaluators (O(1) map reads)
	if sHash != "" {
		snap.TxCnt60s = len(e.w1.s60[sHash])
		snap.TxCnt300s = len(e.w1.s300[sHash])
		snap.TxCnt3600s = len(e.sTx60m[sHash])
		snap.AmtSum300sLak = e.w1.sAmtSum[sHash] / 100
		snap.DistinctRecv5m = len(e.w1.sFanoutAllCnt[sHash])
		snap.Inflow60mLak = e.accInflowSum60m[sHash] / 100
		snap.Outflow60mLak = e.accOutflowSum60m[sHash] / 100
		if snap.Inflow60mLak > 0 {
			snap.OutflowRatio60m = math.Round((float64(snap.Outflow60mLak)/float64(snap.Inflow60mLak))*1000) / 1000
		}
		snap.AbuseFails5m = len(e.w1.sAbuse300[sHash])
		if e.frozenReceiveOnly[sHash] {
			snap.RecvReceiveOnly = 1
		}
	}
	if rHash != "" {
		snap.DistinctSend60m = len(e.accInflowSenders[rHash])
		snap.DistinctBanks60m = len(e.accInflowMembers[rHash])
	}

	res := BehavioralAnomalyResult{Snapshot: snap}
	anomaly := 0
	sAllowed := sHash != "" && e.w1.allowSenders[sHash]

	// 1. Smart Bot Entropy (upgrades R018 for jittered bots)
	if sHash != "" && !sAllowed {
		if cv, _, ok := ComputeSmartBotCV(e.sRecentTs10m[sHash], e.policy.R018MinConsecutive); ok {
			res.Snapshot.BotCadenceCV = math.Round(cv*1000) / 1000
			if cv <= 0.18 {
				res.SmartBotDetected = true
				anomaly += 35
				res.Reasons = append(res.Reasons, "SMART_BOT_LOW_ENTROPY_CADENCE")
			}
		}
	}

	// 2. Behavioral Fingerprint v2 multi-dimensional anomaly scoring
	if fp != nil && sHash != "" {
		fp.ensureRuntimeMaps()
		med, hasMed := e.w1.frozenMedians[sHash]
		p95 := fp.SenderP95[sHash]
		if p95 <= 0 && hasMed {
			p95 = med * 3
		}
		hourMask := fp.SenderHourMask[sHash]
		activeHrs := countBits24(hourMask)
		nightCnt := fp.SenderNightCount[sHash]
		res.Snapshot.SenderNightHist = nightCnt
		res.Snapshot.SenderActiveHours = activeHrs

		if hasMed && med > 0 && ccy == "LAK" && ev.AmountMinor > 0 {
			res.Snapshot.SenderHasBaseline = 1
			ratio50 := float64(ev.AmountMinor) / float64(med)
			ratio95 := float64(ev.AmountMinor) / float64(p95)
			res.Snapshot.AmtVsP50Ratio = math.Round(ratio50*100) / 100
			res.Snapshot.AmtVsP95Ratio = math.Round(ratio95*100) / 100

			if ratio95 >= 10.0 && ev.AmountMinor >= 50_000_000*100 {
				anomaly += 35
				res.Reasons = append(res.Reasons, "AMOUNT_EXCEEDS_10X_P95")
			} else if ratio95 >= 5.0 && ev.AmountMinor >= 20_000_000*100 {
				anomaly += 20
				res.Reasons = append(res.Reasons, "AMOUNT_EXCEEDS_5X_P95")
			}

			// New recipient surprise
			if rHash != "" {
				if peers := e.w1.frozenKnownPairs[sHash]; len(peers) > 0 {
					if _, seen := peers[rHash]; !seen {
						res.Snapshot.IsNewRecipient = 1
						anomaly += 15
					}
				}
			}
			// New cross-bank corridor surprise
			if ev.ToMember != "" {
				if corr := fp.corridorSet[sHash]; len(corr) > 0 {
					if _, seen := corr[ev.ToMember]; !seen {
						res.Snapshot.IsNewCorridor = 1
						anomaly += 20
						res.Reasons = append(res.Reasons, "NEW_CROSS_BANK_CORRIDOR")
					}
				}
			}
			// 24-hour clock fingerprint surprise (unusual hour for THIS specific account)
			if activeHrs >= 4 && !isNearHourActive(hourMask, hour) {
				res.Snapshot.IsUnusualHour = 1
				anomaly += 25
				res.Reasons = append(res.Reasons, "UNUSUAL_ACCOUNT_HOUR_CLOCK")
			}
		}

		// Night-Owl dampening: genuine night-active account (>= 5 historical night tx) shouldn't be over-penalized by solo R029
		if hour >= 0 && hour < 5 && nightCnt >= 5 {
			res.NightOwlDampened = true
		}
	}

	// Pass-through & high velocity contribution to unified anomaly score
	if res.Snapshot.OutflowRatio60m >= 0.85 && res.Snapshot.Inflow60mLak >= 50_000_000 {
		anomaly += 25
	}
	if res.Snapshot.TxCnt60s >= 6 || res.Snapshot.DistinctRecv5m >= 4 {
		anomaly += 15
	}

	if anomaly > 100 {
		anomaly = 100
	}
	res.AnomalyScore = anomaly
	res.Snapshot.AnomalyScore = anomaly

	// Overlay Smart Bot (R018) and High Behavioral Anomaly (A001) onto Wave 2 decision safely.
	matchedSet := map[string]bool{}
	for _, id := range dec.MatchedRules {
		matchedSet[id] = true
	}
	reasons := append([]string{}, dec.ReasonCodes...)
	score := dec.Score
	changed := false

	if res.SmartBotDetected && !matchedSet["R018"] {
		matchedSet["R018"] = true
		reasons = append(reasons, "R018_SMART_BOT_LOW_ENTROPY_CADENCE")
		score += 50
		changed = true
	}
	// A001 fires when AI behavioral fingerprint anomaly >= 90 AND combined with an existing risk signal (>= 50)
	// OR severe multi-factor spike (amount >= 10x p95 + new corridor + unusual hour + new recipient).
	if !sAllowed && anomaly >= 90 && (score >= 50 || (res.Snapshot.IsNewCorridor == 1 && res.Snapshot.IsNewRecipient == 1 && res.Snapshot.IsUnusualHour == 1 && res.Snapshot.AmtVsP95Ratio >= 10.0)) {
		if !matchedSet["A001"] {
			matchedSet["A001"] = true
			reasons = append(reasons, "A001_AI_BEHAVIORAL_ANOMALY_HIGH")
			score += 50
			changed = true
		}
	}

	if changed {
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
		if score == 100 && !dec.AlertEligible && !dec.CooldownSuppressed && sHash != "" {
			cdKey := "V2|" + sHash
			if prev, ok := e.lastAlertEpoch[cdKey]; ok && (ts-prev) < int64(e.policy.Wave1.EpisodeCooldownSeconds) {
				dec.CooldownSuppressed = true
			} else {
				e.lastAlertEpoch[cdKey] = ts
				dec.AlertEntityHash = sHash
				dec.AlertEligible = true
				dec.AlertAction = wave1AlertAction
			}
		}
		res.Snapshot.RuleScore = dec.Score
		res.Snapshot.MatchedRules = dec.MatchedRules
		if dec.AlertEligible {
			res.Snapshot.AlertEligible = 1
		}
	}

	return dec, res
}

// MerchantCandidate represents a Zero-PII account profiled as a likely legitimate merchant / payroll hub
// awaiting human Maker-Checker approval (never auto-exempted!).
type MerchantCandidate struct {
	EntityHashPrefix12 string `json:"entityHashPrefix12"`
	Member             string `json:"member"`
	DistinctSenders    int    `json:"distinctSenders"`
	MedianInflowLak    int64  `json:"medianInflowLak"`
	DaytimePct         int    `json:"daytimePct"`
	ReceiveOnly        bool   `json:"receiveOnly"`
	Status             string `json:"status"`
}

type MerchantCandidateReport struct {
	Contract     string              `json:"contract"`
	GeneratedUtc string              `json:"generatedAtUtc"`
	Count        int                 `json:"count"`
	Candidates   []MerchantCandidate `json:"candidates"`
}

// DiscoverMerchantCandidates identifies receive-only daytime hubs (>= 25 distinct senders) for human review.
func (e *Wave2Evaluator) DiscoverMerchantCandidates(fp *BehavioralFingerprintV2) MerchantCandidateReport {
	rep := MerchantCandidateReport{
		Contract:     MerchantCandidateContract,
		GeneratedUtc: time.Now().UTC().Format(time.RFC3339),
		Candidates:   []MerchantCandidate{},
	}
	if fp == nil {
		return rep
	}
	fp.ensureRuntimeMaps()
	list := make([]MerchantCandidate, 0, 32)
	for rh, senders := range e.frozenRecvSenders {
		if len(senders) < 25 || len(rh) < 12 {
			continue
		}
		if !e.frozenReceiveOnly[rh] {
			continue
		}
		dayPct := fp.RecvDaytimePct[rh]
		if dayPct < 75 {
			continue
		}
		med := e.frozenRecvMedians[rh] / 100
		mem := fp.RecvMemberByHash[rh]
		if mem == "" {
			mem = "UNKNOWN"
		}
		list = append(list, MerchantCandidate{
			EntityHashPrefix12: rh[:12],
			Member:             mem,
			DistinctSenders:    len(senders),
			MedianInflowLak:    med,
			DaytimePct:         dayPct,
			ReceiveOnly:        true,
			Status:             "PENDING_ADMIN_REVIEW",
		})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].DistinctSenders != list[j].DistinctSenders {
			return list[i].DistinctSenders > list[j].DistinctSenders
		}
		return list[i].EntityHashPrefix12 < list[j].EntityHashPrefix12
	})
	if len(list) > maxMerchantCandidates {
		list = list[:maxMerchantCandidates]
	}
	rep.Count = len(list)
	rep.Candidates = list
	return rep
}

func saveMerchantCandidates(path string, rep MerchantCandidateReport) error {
	if path == "" {
		return nil
	}
	raw, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, raw, 0o600)
}

// FeatureSnapshotWriter appends Zero-PII Point-in-Time feature records into daily JSONL files (0600).
type FeatureSnapshotWriter struct {
	dir string
}

func NewFeatureSnapshotWriter(dir string) *FeatureSnapshotWriter {
	if strings.TrimSpace(dir) == "" {
		return nil
	}
	return &FeatureSnapshotWriter{dir: dir}
}

func (w *FeatureSnapshotWriter) AppendBatch(fileName string, items []FeatureSnapshotRecord) error {
	if w == nil || len(items) == 0 {
		return nil
	}
	if err := os.MkdirAll(w.dir, 0o700); err != nil {
		return err
	}
	full := filepath.Join(w.dir, fileName)
	f, err := os.OpenFile(full, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	bw := bufio.NewWriterSize(f, 64*1024)
	enc := json.NewEncoder(bw)
	for i := range items {
		if err := enc.Encode(&items[i]); err != nil {
			return err
		}
	}
	return bw.Flush()
}
