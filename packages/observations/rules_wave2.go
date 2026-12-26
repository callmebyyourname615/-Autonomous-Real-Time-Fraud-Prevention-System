package observations

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"time"
)

const (
	Wave2RulesContract  = "lmps-wave2-rules-v1"
	Wave2PolicyContract = "lmps-wave2-policy-v1"
)

// Wave2Policy extends Wave1Policy with explicit, reviewed thresholds for all 22 Wave 2 rules
// (20 single rules + C001/C007 composites) so Wave 1 + Wave 2 = 33 official Plan rules run together.
type Wave2Policy struct {
	SchemaVersion string      `json:"schemaVersion"`
	Wave1         Wave1Policy `json:"wave1"`

	// Pass-through / Mule flow (R006, R021, R022, R023, R024, R026, C001, C007)
	R006RapidOutflowSeconds int   `json:"r006RapidOutflowSeconds"`
	R006MinLak              int64 `json:"r006MinLak"`
	R006MinOutflowPct       int64 `json:"r006MinOutflowPct"`
	R021MinInflowLak60m     int64 `json:"r021MinInflowLak60m"`
	R021MinInflowCount60m   int   `json:"r021MinInflowCount60m"`
	R021MinOutflowPct       int64 `json:"r021MinOutflowPct"`
	R022MinMembers60m       int   `json:"r022MinMembers60m"`
	R023MinSenders60m       int   `json:"r023MinSenders60m"`
	R023MinOutflowLak       int64 `json:"r023MinOutflowLak"`
	R024MinInflowLak        int64 `json:"r024MinInflowLak"`
	R024MinReceivers60m     int   `json:"r024MinReceivers60m"`
	R026MinTurnovers24h     int   `json:"r026MinTurnovers24h"`

	// Behavioral & Structuring (R007, R018, R020, R025, R027, R028, R032-R034, R036-R040)
	R007MinTx60m              int   `json:"r007MinTx60m"`
	R007MinBaselineRatio      int   `json:"r007MinBaselineRatio"`
	R018MinConsecutive        int   `json:"r018MinConsecutive"`
	R018MaxJitterSec          int64 `json:"r018MaxJitterSec"`
	R020MinConcurrent         int   `json:"r020MinConcurrent"`
	R025MinSenders60m         int   `json:"r025MinSenders60m"`
	R025MinNewSenderPct       int   `json:"r025MinNewSenderPct"`
	R027InactiveDays          int   `json:"r027InactiveDays"`
	R027MinLak                int64 `json:"r027MinLak"`
	R028MinIncomingLak60m     int64 `json:"r028MinIncomingLak60m"`
	R028MinMedianRatio        int64 `json:"r028MinMedianRatio"`
	R032MinDraftTx            int   `json:"r032MinDraftTx"`
	R032MinThb                int64 `json:"r032MinThb"`
	R032MinUsd                int64 `json:"r032MinUsd"`
	R032MinCny                int64 `json:"r032MinCny"`
	R033MinNewReceivers60m    int   `json:"r033MinNewReceivers60m"`
	R034MinDraftInflows       int   `json:"r034MinDraftInflows"`
	R034MinOutflowLak         int64 `json:"r034MinOutflowLak"`
	R036MinRepeats10m         int   `json:"r036MinRepeats10m"`
	R036MinLak                int64 `json:"r036MinLak"`
	R037MinSenders60m         int   `json:"r037MinSenders60m"`
	R037MinLak                int64 `json:"r037MinLak"`
	R038SmallMaxLak           int64 `json:"r038SmallMaxLak"`
	R038LargeMinLak           int64 `json:"r038LargeMinLak"`
	R038WindowSeconds         int   `json:"r038WindowSeconds"`
	R039MinMembers15m         int   `json:"r039MinMembers15m"`
	R039MinCumulativeLak15m   int64 `json:"r039MinCumulativeLak15m"`
	R040MinSplitDaysIn7d      int   `json:"r040MinSplitDaysIn7d"`
}

func ParseWave2Policy(data []byte) (*Wave2Policy, string, error) {
	if len(data) == 0 || len(data) > 262144 {
		return nil, "", failure("WAVE2_POLICY_SIZE_INVALID")
	}
	var p Wave2Policy
	if err := decodeClosed(data, &p, true); err != nil {
		return nil, "", failure("WAVE2_POLICY_INVALID")
	}
	if p.SchemaVersion != Wave2PolicyContract {
		return nil, "", failure("WAVE2_POLICY_INVALID")
	}
	// Validate embedded Wave1Policy fields using Wave1 rules.
	w1 := p.Wave1
	if w1.SchemaVersion != Wave1PolicyContract || !namePattern.MatchString(w1.Version) ||
		strings.TrimSpace(w1.EvidenceRef) == "" || len(w1.EvidenceRef) > 256 ||
		(w1.Purpose != "CANDIDATE_REVIEW_ONLY" && w1.Purpose != "SYNTHETIC_TEST_ONLY") ||
		len(w1.Members) < 1 || len(w1.Members) > 100 ||
		w1.EpisodeCooldownSeconds < 60 || w1.EpisodeCooldownSeconds > 86400 ||
		p.R006RapidOutflowSeconds < 60 || p.R006MinLak <= 0 || p.R006MinOutflowPct < 50 || p.R006MinOutflowPct > 100 ||
		p.R021MinInflowLak60m <= 0 || p.R021MinInflowCount60m < 1 || p.R021MinOutflowPct < 50 || p.R021MinOutflowPct > 100 ||
		p.R022MinMembers60m < 2 || p.R023MinSenders60m < 2 || p.R023MinOutflowLak <= 0 ||
		p.R024MinInflowLak <= 0 || p.R024MinReceivers60m < 2 || p.R026MinTurnovers24h < 2 ||
		p.R007MinTx60m < 3 || p.R007MinBaselineRatio < 2 || p.R018MinConsecutive < 4 || p.R018MaxJitterSec < 0 ||
		p.R020MinConcurrent < 2 || p.R025MinSenders60m < 3 || p.R025MinNewSenderPct < 50 || p.R025MinNewSenderPct > 100 ||
		p.R027InactiveDays < 3 || p.R027MinLak <= 0 || p.R028MinIncomingLak60m <= 0 || p.R028MinMedianRatio < 2 ||
		p.R032MinDraftTx < 2 || p.R032MinThb <= 0 || p.R032MinUsd <= 0 || p.R032MinCny <= 0 ||
		p.R033MinNewReceivers60m < 2 || p.R034MinDraftInflows < 2 || p.R034MinOutflowLak <= 0 ||
		p.R036MinRepeats10m < 3 || p.R036MinLak <= 0 || p.R037MinSenders60m < 3 || p.R037MinLak <= 0 ||
		p.R038SmallMaxLak <= 0 || p.R038LargeMinLak <= p.R038SmallMaxLak || p.R038WindowSeconds < 60 ||
		p.R039MinMembers15m < 2 || p.R039MinCumulativeLak15m <= 0 || p.R040MinSplitDaysIn7d < 2 {
		return nil, "", failure("WAVE2_POLICY_INVALID")
	}
	for _, h := range append(append([]string{}, w1.AllowlistedSenderHashes...), w1.AllowlistedReceiverHashes...) {
		if !validWitness(h) {
			return nil, "", failure("WAVE2_POLICY_ALLOWLIST_HASH_INVALID")
		}
	}
	sum := sha256.Sum256(data)
	return &p, hex.EncodeToString(sum[:]), nil
}

// Wave2Event extends Wave1Event with RequestTimeParsed & ResponseTimeParsed (for R020 concurrency).
type Wave2Event struct {
	Wave1Event
	RequestTimeParsed  time.Time
	ResponseTimeParsed time.Time
}

type timedSenderAmt struct {
	ts     int64
	sender string
	member string
	minor  int64
}

type timedInterval struct {
	start int64
	end   int64
}

type timedMemberAmt struct {
	ts     int64
	member string
	minor  int64
}

// Wave2Evaluator wraps Wave1Evaluator and adds all 22 Wave 2 official Plan rules.
type Wave2Evaluator struct {
	policy *Wave2Policy
	w1     *Wave1Evaluator

	// Draft baseline accumulators (frozen at FreezeBaseline for zero leakage)
	draftDaysCount     int
	draftDaySeen       map[string]bool
	draftSenderTxCount map[string]int
	draftSenderCcys    map[string]map[string]struct{}
	draftRecvInflows   map[string]*baselineReservoir
	draftRecvSenders   map[string]map[string]struct{}
	draftHasOutflow    map[string]bool
	lastSeenEpoch      map[string]int64

	// Frozen baselines (read-only during holdout/live)
	frozenSenderHourlyRate map[string]int // avg tx per day * 100 (integer)
	frozenSenderCcys       map[string]map[string]struct{}
	frozenRecvMedians      map[string]int64
	frozenRecvSenders      map[string]map[string]struct{}
	frozenReceiveOnly      map[string]bool

	// Pass-through / Flow windows (successful OK & !ShouldRevert, LAK)
	accInflow60m      map[string][]timedSenderAmt
	accInflowSum60m   map[string]int64
	accInflowSenders  map[string]map[string]int
	accInflowMembers  map[string]map[string]int
	accOutflow60m     map[string][]timedAmt
	accOutflowSum60m  map[string]int64
	accOutflow15m     map[string][]timedAmt
	accOutflowSum15m  map[string]int64
	accOutflowRcv60m  map[string][]timedKey
	accOutflowRcvCnt  map[string]map[string]int
	accTurnover24h    map[string][]int64 // episode timestamps (spaced >= 3600s)
	accR027Active     map[string]int64   // epoch when account reactivated (valid 24h for C007)
	accR028Active     map[string]int64   // epoch when inflow spiked (valid 2h for C007)

	// Behavioral / Structuring windows
	sTx60m           map[string][]int64
	sRecentTs10m     map[string][]int64
	sIntervals       map[string][]timedInterval
	sNewRcv60m       map[string][]timedKey
	sNewRcvCnt       map[string]map[string]int
	sAmt10m          map[string][]timedAmt
	rSimilar60m      map[string][]timedSenderAmt // bucketed by 5% band on query
	pairSmallTest30m map[string]int64            // "sHash|rHash" -> last small OK test epoch
	sSplit15m        map[string][]timedMemberAmt
	sOutRounds60m    map[string][]timedMemberAmt
	sSplitDays7d     map[string]map[string]int64 // sHash -> dayStr -> epoch
	lastAlertEpoch   map[string]int64            // Unified 15m cooldown across Wave 1 + Wave 2
	fpV2             *BehavioralFingerprintV2    // Phase 1 rich 24h clock + p95 + corridor fingerprint
}

func NewWave2Evaluator(policy *Wave2Policy) *Wave2Evaluator {
	return &Wave2Evaluator{
		policy:             policy,
		w1:                 NewWave1Evaluator(&policy.Wave1),
		draftDaySeen:       map[string]bool{},
		draftSenderTxCount: map[string]int{},
		draftSenderCcys:    map[string]map[string]struct{}{},
		draftRecvInflows:   map[string]*baselineReservoir{},
		draftRecvSenders:   map[string]map[string]struct{}{},
		draftHasOutflow:    map[string]bool{},
		lastSeenEpoch:      map[string]int64{},

		accInflow60m:     map[string][]timedSenderAmt{},
		accInflowSum60m:  map[string]int64{},
		accInflowSenders: map[string]map[string]int{},
		accInflowMembers: map[string]map[string]int{},
		accOutflow60m:    map[string][]timedAmt{},
		accOutflowSum60m: map[string]int64{},
		accOutflow15m:    map[string][]timedAmt{},
		accOutflowSum15m: map[string]int64{},
		accOutflowRcv60m: map[string][]timedKey{},
		accOutflowRcvCnt: map[string]map[string]int{},
		accTurnover24h:   map[string][]int64{},
		accR027Active:    map[string]int64{},
		accR028Active:    map[string]int64{},

		sTx60m:           map[string][]int64{},
		sRecentTs10m:     map[string][]int64{},
		sIntervals:       map[string][]timedInterval{},
		sNewRcv60m:       map[string][]timedKey{},
		sNewRcvCnt:       map[string]map[string]int{},
		sAmt10m:          map[string][]timedAmt{},
		rSimilar60m:      map[string][]timedSenderAmt{},
		pairSmallTest30m: map[string]int64{},
		sSplit15m:        map[string][]timedMemberAmt{},
		sOutRounds60m:    map[string][]timedMemberAmt{},
		sSplitDays7d:     map[string]map[string]int64{},
		lastAlertEpoch:   map[string]int64{},
	}
}

func (e *Wave2Evaluator) FreezeBaseline() (senders, receivers int) {
	if e.w1.baselineFrozen {
		return len(e.w1.frozenMedians), len(e.frozenRecvMedians)
	}
	senders = e.w1.FreezeBaseline()
	days := e.draftDaysCount
	if days < 1 {
		days = 1
	}
	e.frozenSenderHourlyRate = make(map[string]int, len(e.draftSenderTxCount)/2)
	for sh, c := range e.draftSenderTxCount {
		if c >= 5 {
			// Max(1, round(c / days)) per-day baseline; hourly avg approximated cleanly with floor 1.
			perDay := c / days
			if perDay < 1 {
				perDay = 1
			}
			e.frozenSenderHourlyRate[sh] = perDay
		}
	}
	e.frozenSenderCcys = e.draftSenderCcys
	e.frozenRecvMedians = make(map[string]int64, len(e.draftRecvInflows)/2)
	e.frozenReceiveOnly = make(map[string]bool)
	for rh, b := range e.draftRecvInflows {
		if b.seen >= e.policy.Wave1.C002MinBaselineTx && len(b.vals) > 0 {
			sort.Slice(b.vals, func(i, j int) bool { return b.vals[i] < b.vals[j] })
			med := b.vals[len(b.vals)/2]
			if med > 0 {
				e.frozenRecvMedians[rh] = med
			}
		}
		if b.seen >= e.policy.R034MinDraftInflows && !e.draftHasOutflow[rh] {
			e.frozenReceiveOnly[rh] = true
		}
	}
	e.frozenRecvSenders = e.draftRecvSenders
	e.draftSenderTxCount = nil
	e.draftSenderCcys = nil
	e.draftRecvInflows = nil
	e.draftRecvSenders = nil
	e.draftHasOutflow = nil
	return senders, len(e.frozenRecvMedians)
}

func (e *Wave2Evaluator) Prune(cutoffEpoch int64) {
	e.w1.Prune(cutoffEpoch)
	cut24h := cutoffEpoch - 86400
	cut7d := cutoffEpoch - 7*86400

	for k, q := range e.accInflow60m {
		if len(q) == 0 || q[len(q)-1].ts < cutoffEpoch {
			delete(e.accInflow60m, k)
			delete(e.accInflowSum60m, k)
			delete(e.accInflowSenders, k)
			delete(e.accInflowMembers, k)
		}
	}
	for k, q := range e.accOutflow60m {
		if len(q) == 0 || q[len(q)-1].ts < cutoffEpoch {
			delete(e.accOutflow60m, k)
			delete(e.accOutflowSum60m, k)
		}
	}
	for k, q := range e.accOutflow15m {
		if len(q) == 0 || q[len(q)-1].ts < cutoffEpoch {
			delete(e.accOutflow15m, k)
			delete(e.accOutflowSum15m, k)
		}
	}
	for k, q := range e.accOutflowRcv60m {
		if len(q) == 0 || q[len(q)-1].ts < cutoffEpoch {
			delete(e.accOutflowRcv60m, k)
			delete(e.accOutflowRcvCnt, k)
		}
	}
	for k, q := range e.accTurnover24h {
		if len(q) == 0 || q[len(q)-1] < cut24h {
			delete(e.accTurnover24h, k)
		}
	}
	for k, ts := range e.accR027Active {
		if ts < cut24h {
			delete(e.accR027Active, k)
		}
	}
	for k, ts := range e.accR028Active {
		if ts < cutoffEpoch-7200 {
			delete(e.accR028Active, k)
		}
	}
	for k, q := range e.sTx60m {
		if len(q) == 0 || q[len(q)-1] < cutoffEpoch {
			delete(e.sTx60m, k)
		}
	}
	for k, q := range e.sRecentTs10m {
		if len(q) == 0 || q[len(q)-1] < cutoffEpoch {
			delete(e.sRecentTs10m, k)
		}
	}
	for k, q := range e.sIntervals {
		if len(q) == 0 || q[len(q)-1].end < cutoffEpoch {
			delete(e.sIntervals, k)
		}
	}
	for k, q := range e.sNewRcv60m {
		if len(q) == 0 || q[len(q)-1].ts < cutoffEpoch {
			delete(e.sNewRcv60m, k)
			delete(e.sNewRcvCnt, k)
		}
	}
	for k, q := range e.sAmt10m {
		if len(q) == 0 || q[len(q)-1].ts < cutoffEpoch {
			delete(e.sAmt10m, k)
		}
	}
	for k, q := range e.rSimilar60m {
		if len(q) == 0 || q[len(q)-1].ts < cutoffEpoch {
			delete(e.rSimilar60m, k)
		}
	}
	for k, ts := range e.pairSmallTest30m {
		if ts < cutoffEpoch {
			delete(e.pairSmallTest30m, k)
		}
	}
	for k, q := range e.sSplit15m {
		if len(q) == 0 || q[len(q)-1].ts < cutoffEpoch {
			delete(e.sSplit15m, k)
		}
	}
	for k, q := range e.sOutRounds60m {
		if len(q) == 0 || q[len(q)-1].ts < cutoffEpoch {
			delete(e.sOutRounds60m, k)
		}
	}
	for k, dm := range e.sSplitDays7d {
		for d, ts := range dm {
			if ts < cut7d {
				delete(dm, d)
			}
		}
		if len(dm) == 0 {
			delete(e.sSplitDays7d, k)
		}
	}
	cdCut := cutoffEpoch - int64(e.policy.Wave1.EpisodeCooldownSeconds)
	for k, ts := range e.lastAlertEpoch {
		if ts < cdCut {
			delete(e.lastAlertEpoch, k)
		}
	}
}

func appendTimedAmt(q []timedAmt, sum int64, ts, minor, winSec int64) ([]timedAmt, int64) {
	q = append(q, timedAmt{ts: ts, minor: minor})
	sum += minor
	cut := ts - winSec
	i := 0
	for i < len(q) && q[i].ts < cut {
		sum -= q[i].minor
		i++
	}
	if i > 0 {
		q = q[i:]
	}
	return q, sum
}

func (e *Wave2Evaluator) Evaluate(ev Wave2Event, recordDraftBaseline bool) Wave1Decision {
	// Run Wave 1 evaluation first (suppress Wave 1's own cooldown by letting Wave 2 unify cooldown!).
	w1Saved := e.w1.lastAlertEpoch
	e.w1.lastAlertEpoch = map[string]int64{} // Evaluate raw Wave 1 score without mutating cooldown yet
	dec := e.w1.Evaluate(ev.Wave1Event, recordDraftBaseline)
	e.w1.lastAlertEpoch = w1Saved

	if !e.w1.memberSet[ev.FromMember] && !e.w1.memberSet[ev.ToMember] {
		return dec
	}

	txLao := ev.TxTime.In(wave1LaoZone)
	ts := txLao.Unix()
	dayStr := txLao.Format("2006-01-02")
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
	sAllowed := sHash != "" && e.w1.allowSenders[sHash]
	rAllowed := rHash != "" && e.w1.allowReceivers[rHash]

	// Record Wave 2 draft baseline statistics while unfrozen.
	if recordDraftBaseline && !e.w1.baselineFrozen {
		if !e.draftDaySeen[dayStr] {
			e.draftDaySeen[dayStr] = true
			e.draftDaysCount++
		}
		if sHash != "" {
			e.draftSenderTxCount[sHash]++
			e.draftHasOutflow[sHash] = true
			if ccy != "" {
				cm := e.draftSenderCcys[sHash]
				if cm == nil {
					cm = map[string]struct{}{}
					e.draftSenderCcys[sHash] = cm
				}
				cm[ccy] = struct{}{}
			}
		}
		if rHash != "" && isSuccess {
			if ccy == "LAK" && ev.AmountMinor > 0 {
				b := e.draftRecvInflows[rHash]
				if b == nil {
					b = &baselineReservoir{vals: make([]int64, 0, 8)}
					e.draftRecvInflows[rHash] = b
				}
				b.seen++
				if len(b.vals) < wave1BaselineCap {
					b.vals = append(b.vals, ev.AmountMinor)
				} else {
					b.vals[b.seen%wave1BaselineCap] = ev.AmountMinor
				}
			}
			if sHash != "" {
				sm := e.draftRecvSenders[rHash]
				if sm == nil {
					sm = map[string]struct{}{}
					e.draftRecvSenders[rHash] = sm
				}
				if len(sm) < 128 {
					sm[sHash] = struct{}{}
				}
			}
		}
	}

	score := dec.Score
	matchedSet := map[string]bool{}
	for _, id := range dec.MatchedRules {
		matchedSet[id] = true
	}
	reasons := append([]string{}, dec.ReasonCodes...)
	addRule := func(id, reason string, pts int) {
		if !matchedSet[id] {
			matchedSet[id] = true
			score += pts
		}
		if reason != "" {
			reasons = append(reasons, reason)
		}
	}

	// Track inactivity gap BEFORE updating lastSeenEpoch (R027).
	inactSec := int64(e.policy.R027InactiveDays) * 86400
	if sHash != "" {
		if prev, ok := e.lastSeenEpoch[sHash]; ok && (ts-prev) >= inactSec && ccy == "LAK" && ev.AmountMinor >= e.policy.R027MinLak*100 {
			addRule("R027", "R027_DORMANT_SENDER_REACTIVATION", 40)
			e.accR027Active[sHash] = ts
		}
		e.lastSeenEpoch[sHash] = ts
	}
	if rHash != "" {
		if prev, ok := e.lastSeenEpoch[rHash]; ok && (ts-prev) >= inactSec && ccy == "LAK" && ev.AmountMinor >= e.policy.R027MinLak*100 && isSuccess {
			addRule("R027", "R027_DORMANT_RECEIVER_REACTIVATION", 40)
			e.accR027Active[rHash] = ts
		}
		e.lastSeenEpoch[rHash] = ts
	}

	// --- RECEIVER-SIDE RULES (R022, R025, R028, R037 + inflow ledger for R006/R021/R023/R024) ---
	if rHash != "" && isSuccess && ccy == "LAK" && ev.AmountMinor > 0 {
		q := append(e.accInflow60m[rHash], timedSenderAmt{ts: ts, sender: sHash, member: ev.FromMember, minor: ev.AmountMinor})
		sum := e.accInflowSum60m[rHash] + ev.AmountMinor
		sc := e.accInflowSenders[rHash]
		if sc == nil {
			sc = map[string]int{}
			e.accInflowSenders[rHash] = sc
		}
		mc := e.accInflowMembers[rHash]
		if mc == nil {
			mc = map[string]int{}
			e.accInflowMembers[rHash] = mc
		}
		if sHash != "" {
			sc[sHash]++
		}
		if ev.FromMember != "" {
			mc[ev.FromMember]++
		}
		cut := ts - 3600
		i := 0
		for i < len(q) && q[i].ts < cut {
			sum -= q[i].minor
			if q[i].sender != "" {
				sc[q[i].sender]--
				if sc[q[i].sender] <= 0 {
					delete(sc, q[i].sender)
				}
			}
			if q[i].member != "" {
				mc[q[i].member]--
				if mc[q[i].member] <= 0 {
					delete(mc, q[i].member)
				}
			}
			i++
		}
		if i > 0 {
			q = q[i:]
		}
		e.accInflow60m[rHash] = q
		e.accInflowSum60m[rHash] = sum

		if !rAllowed {
			// R022: Multiple distinct source banks paying one P2P receiver in 60m
			if isP2P && len(mc) >= e.policy.R022MinMembers60m {
				addRule("R022", "R022_MULTI_BANK_P2P_SENDERS_60M", 40)
			}
			// R025: High new-sender ratio on P2P receiver (requires frozen baseline)
			if e.w1.baselineFrozen && isP2P && len(sc) >= e.policy.R025MinSenders60m {
				known := e.frozenRecvSenders[rHash]
				newCnt := 0
				for sh := range sc {
					if _, ok := known[sh]; !ok {
						newCnt++
					}
				}
				if newCnt*100 >= len(sc)*e.policy.R025MinNewSenderPct {
					addRule("R025", "R025_HIGH_NEW_SENDER_RATIO_60M", 40)
				}
			}
			// R028: Spike in incoming value vs frozen 21-day median inflow
			if e.w1.baselineFrozen && sum >= e.policy.R028MinIncomingLak60m*100 {
				if med, ok := e.frozenRecvMedians[rHash]; ok && sum >= med*e.policy.R028MinMedianRatio {
					addRule("R028", "R028_INCOMING_VALUE_SPIKE_60M", 40)
					e.accR028Active[rHash] = ts
				}
			}
			// R037: Similar amounts (+/-5%) from several distinct senders to P2P receiver in 60m
			if isP2P && ev.AmountMinor >= e.policy.R037MinLak*100 {
				rs := append(e.rSimilar60m[rHash], timedSenderAmt{ts: ts, sender: sHash, minor: ev.AmountMinor})
				j := 0
				for j < len(rs) && rs[j].ts < cut {
					j++
				}
				if j > 0 {
					rs = rs[j:]
				}
				e.rSimilar60m[rHash] = rs
				lo := ev.AmountMinor * 95 / 100
				hi := ev.AmountMinor * 105 / 100
				simSenders := map[string]struct{}{}
				for _, item := range rs {
					if item.minor >= lo && item.minor <= hi && item.sender != "" {
						simSenders[item.sender] = struct{}{}
					}
				}
				if len(simSenders) >= e.policy.R037MinSenders60m {
					addRule("R037", "R037_SIMILAR_AMOUNTS_MULTI_SENDERS_60M", 50)
				}
			}
		}
	}

	// --- SENDER-SIDE WAVE 2 RULES ---
	if sHash != "" {
		// Pass-through / Flow rules on sender (comparing sender's outflows against sender's recent inflows as receiver!)
		if isSuccess && ccy == "LAK" && ev.AmountMinor > 0 {
			e.accOutflow60m[sHash], e.accOutflowSum60m[sHash] = appendTimedAmt(e.accOutflow60m[sHash], e.accOutflowSum60m[sHash], ts, ev.AmountMinor, 3600)
			{
				rq := append(e.sOutRounds60m[sHash], timedMemberAmt{ts: ts, member: ev.ToMember, minor: ev.AmountMinor})
				cut60 := ts - 3600
				ri := 0
				for ri < len(rq) && rq[ri].ts < cut60 {
					ri++
				}
				if ri > 0 {
					rq = rq[ri:]
				}
				e.sOutRounds60m[sHash] = rq
			}
			e.accOutflow15m[sHash], e.accOutflowSum15m[sHash] = appendTimedAmt(e.accOutflow15m[sHash], e.accOutflowSum15m[sHash], ts, ev.AmountMinor, int64(e.policy.R006RapidOutflowSeconds))
			if rHash != "" {
				e.accOutflowRcv60m[sHash], e.accOutflowRcvCnt[sHash] = appendWindowKey(e.accOutflowRcv60m[sHash], e.accOutflowRcvCnt[sHash], ts, rHash, 3600)
			}

			inSum := e.accInflowSum60m[sHash]
			inList := e.accInflow60m[sHash]
			outSum60 := e.accOutflowSum60m[sHash]
			outSum15 := e.accOutflowSum15m[sHash]

			if !sAllowed && inSum > 0 && len(inList) > 0 {
				// R006: Rapid outflow within 15m of recent inflow
				recentIn15 := int64(0)
				cut15 := ts - int64(e.policy.R006RapidOutflowSeconds)
				for k := len(inList) - 1; k >= 0 && inList[k].ts >= cut15; k-- {
					recentIn15 += inList[k].minor
				}
				if recentIn15 >= e.policy.R006MinLak*100 && outSum15*100 >= recentIn15*e.policy.R006MinOutflowPct {
					addRule("R006", "R006_RAPID_OUTFLOW_15M", 50)
				}
				// R021: Outflow ratio >= 85% over 60m
				if inSum >= e.policy.R021MinInflowLak60m*100 && len(inList) >= e.policy.R021MinInflowCount60m &&
					outSum60*100 >= inSum*e.policy.R021MinOutflowPct {
					addRule("R021", "R021_HIGH_OUTFLOW_RATIO_60M", 50)

					// R026: Repeated turnover episodes (>= 3 distinct 60m episodes in 24h)
					tq := e.accTurnover24h[sHash]
					if len(tq) == 0 || (ts-tq[len(tq)-1]) >= 3600 {
						tq = appendWindowInt(tq, ts, 86400)
						e.accTurnover24h[sHash] = tq
					}
					if len(tq) >= e.policy.R026MinTurnovers24h {
						addRule("R026", "R026_REPEATED_TURNOVER_24H", 100)
					}

					// C001 = R004 (distinct senders >= threshold) + R022 (multi-bank inflows) + R021 (near-total outflow)
					inSendersCnt := len(e.accInflowSenders[sHash])
					inMembersCnt := len(e.accInflowMembers[sHash])
					if inSendersCnt >= e.policy.Wave1.R004P2PMinSenders3600s && inMembersCnt >= e.policy.R022MinMembers60m {
						addRule("R004", "R004_INFLOW_MULTI_SENDERS_FOR_C001", 0)
						addRule("R022", "R022_INFLOW_MULTI_BANKS_FOR_C001", 0)
						addRule("C001", "C001_MULE_CONSOLIDATION_OUTFLOW", 100)
					}
				}
				// R023: Consolidation (many senders in 60m -> single large outflow >= 80% of inflows)
				if len(e.accInflowSenders[sHash]) >= e.policy.R023MinSenders60m &&
					ev.AmountMinor >= e.policy.R023MinOutflowLak*100 &&
					ev.AmountMinor*100 >= inSum*80 {
					addRule("R023", "R023_RAPID_CONSOLIDATION_OUTFLOW", 80)
				}
				// R024: Distribution (large inflow >= min -> split out to >= 5 distinct receivers >= 80%)
				if inSum >= e.policy.R024MinInflowLak*100 &&
					len(e.accOutflowRcvCnt[sHash]) >= e.policy.R024MinReceivers60m &&
					outSum60*100 >= inSum*80 {
					addRule("R024", "R024_RAPID_DISTRIBUTION_60M", 80)
					// C007 = R027 (reactivated) + R028 (inflow spike) + R024 (distribution)
					if r27Ts, ok1 := e.accR027Active[sHash]; ok1 && (ts-r27Ts) <= 86400 {
						if r28Ts, ok2 := e.accR028Active[sHash]; ok2 && (ts-r28Ts) <= 7200 {
							addRule("R027", "R027_FOR_C007", 0)
							addRule("R028", "R028_FOR_C007", 0)
							addRule("C007", "C007_DORMANT_INFLOW_REDISTRIBUTION", 100)
						}
					}
				}
			}

			// R038: Small test (<= smallMax) followed by large transfer (>= largeMin) to exact same receiver within 30m
			if rHash != "" {
				pk := sHash + "|" + rHash
				if ev.AmountMinor <= e.policy.R038SmallMaxLak*100 {
					e.pairSmallTest30m[pk] = ts
				} else if ev.AmountMinor >= e.policy.R038LargeMinLak*100 {
					if smallTs, ok := e.pairSmallTest30m[pk]; ok && (ts-smallTs) <= int64(e.policy.R038WindowSeconds) {
						addRule("R038", "R038_SMALL_TEST_THEN_LARGE_TRANSFER", 80)
						if e.w1.baselineFrozen {
							if _, seen := e.w1.frozenKnownPairs[sHash][rHash]; !seen {
								addRule("R003", "R003_NEW_RECIPIENT_WITH_R038", 20)
							}
						}
					}
				}
			}
		}

		if !sAllowed {
			// R007: Unusual 60m frequency vs frozen 21-day daily baseline
			q60m := appendWindowInt(e.sTx60m[sHash], ts, 3600)
			e.sTx60m[sHash] = q60m
			if e.w1.baselineFrozen && len(q60m) >= e.policy.R007MinTx60m {
				if basePerDay, ok := e.frozenSenderHourlyRate[sHash]; ok && len(q60m) >= basePerDay*e.policy.R007MinBaselineRatio {
					addRule("R007", "R007_UNUSUAL_FREQUENCY_VS_BASELINE", 40)
				}
			}

			// R018: Regular bot-like timing in 10m (constant intervals with jitter <= maxJitterSec)
			q10 := appendWindowInt(e.sRecentTs10m[sHash], ts, 600)
			e.sRecentTs10m[sHash] = q10
			if len(q10) >= e.policy.R018MinConsecutive {
				tail := q10[len(q10)-e.policy.R018MinConsecutive:]
				minGap, maxGap := int64(1<<62), int64(-1)
				for k := 1; k < len(tail); k++ {
					g := tail[k] - tail[k-1]
					if g < minGap {
						minGap = g
					}
					if g > maxGap {
						maxGap = g
					}
				}
				if minGap >= 1 && (maxGap-minGap) <= e.policy.R018MaxJitterSec {
					addRule("R018", "R018_REGULAR_BOT_TIMING_10M", 50)
				}
			}

			// R020: Concurrent overlapping [requesttime, responsetime] payments
			if !ev.RequestTimeParsed.IsZero() && !ev.ResponseTimeParsed.IsZero() && !ev.ResponseTimeParsed.Before(ev.RequestTimeParsed) {
				reqS, respS := ev.RequestTimeParsed.Unix(), ev.ResponseTimeParsed.Unix()
				iv := e.sIntervals[sHash]
				kept := iv[:0]
				overlap := 1
				for _, item := range iv {
					if item.end >= reqS-60 {
						kept = append(kept, item)
						if item.start <= respS && item.end >= reqS {
							overlap++
						}
					}
				}
				kept = append(kept, timedInterval{start: reqS, end: respS})
				e.sIntervals[sHash] = kept
				if overlap >= e.policy.R020MinConcurrent {
					addRule("R020", "R020_CONCURRENT_PAYMENTS", 40)
				}
			}

			// R032: Sudden foreign currency change vs frozen single-currency baseline
			if e.w1.baselineFrozen && ccy != "" {
				if prevCcys, ok := e.frozenSenderCcys[sHash]; ok && len(prevCcys) == 1 {
					if _, had := prevCcys[ccy]; !had {
						if (ccy == "THB" && ev.AmountMinor >= e.policy.R032MinThb*100) ||
							(ccy == "USD" && ev.AmountMinor >= e.policy.R032MinUsd*100) ||
							(ccy == "CNY" && ev.AmountMinor >= e.policy.R032MinCny*100) {
							addRule("R032", "R032_NEW_FOREIGN_CURRENCY_HIGH_VAL", 40)
						}
					}
				}
			}

			// R033: Many unseen recipients in 60m (P2P prioritized, requires frozen baseline)
			if e.w1.baselineFrozen && isP2P && rHash != "" {
				if _, seen := e.w1.frozenKnownPairs[sHash][rHash]; !seen {
					qN, cN := appendWindowKey(e.sNewRcv60m[sHash], e.sNewRcvCnt[sHash], ts, rHash, 3600)
					e.sNewRcv60m[sHash], e.sNewRcvCnt[sHash] = qN, cN
					if len(cN) >= e.policy.R033MinNewReceivers60m {
						addRule("R033", "R033_MANY_NEW_P2P_RECIPIENTS_60M", 50)
					}
				}
			}

			// R034: Shift from receive-only account in Draft to sending large outflow
			if e.w1.baselineFrozen && e.frozenReceiveOnly[sHash] && ccy == "LAK" && ev.AmountMinor >= e.policy.R034MinOutflowLak*100 {
				addRule("R034", "R034_SHIFT_RECEIVE_TO_SEND", 40)
			}

			// R036: Repeated exact amounts >= minLak in 10m
			if ccy == "LAK" && ev.AmountMinor >= e.policy.R036MinLak*100 {
				qa := append(e.sAmt10m[sHash], timedAmt{ts: ts, minor: ev.AmountMinor})
				cut10 := ts - 600
				i := 0
				for i < len(qa) && qa[i].ts < cut10 {
					i++
				}
				if i > 0 {
					qa = qa[i:]
				}
				e.sAmt10m[sHash] = qa
				same := 0
				for _, item := range qa {
					if item.minor == ev.AmountMinor {
						same++
					}
				}
				if same >= e.policy.R036MinRepeats10m {
					addRule("R036", "R036_REPEATED_EXACT_AMOUNT_10M", 50)
				}
			}

			// R039: Splitting across >= 3 distinct destination banks in 15m with cumulative LAK >= min
			// + R040: Repeated splitting across >= 3 distinct days in 7d
			// + C005 enhancement: R039 + R015 -> Score 100!
			if ccy == "LAK" && ev.AmountMinor > 0 && ev.ToMember != "" {
				qs := append(e.sSplit15m[sHash], timedMemberAmt{ts: ts, member: ev.ToMember, minor: ev.AmountMinor})
				cut15 := ts - 900
				i := 0
				for i < len(qs) && qs[i].ts < cut15 {
					i++
				}
				if i > 0 {
					qs = qs[i:]
				}
				e.sSplit15m[sHash] = qs
				mems := map[string]struct{}{}
				sum15 := int64(0)
				for _, item := range qs {
					mems[item.member] = struct{}{}
					sum15 += item.minor
				}
				if len(mems) >= e.policy.R039MinMembers15m && sum15 >= e.policy.R039MinCumulativeLak15m*100 {
					addRule("R039", "R039_SPLITTING_ACROSS_MEMBERS_15M", 50)
					if matchedSet["R015"] {
						addRule("C005", "C005_SPLIT_ACROSS_BANKS_AND_RECIPIENTS", 100)
					}
					dm := e.sSplitDays7d[sHash]
					if dm == nil {
						dm = map[string]int64{}
						e.sSplitDays7d[sHash] = dm
					}
					dm[dayStr] = ts
					cut7 := ts - 7*86400
					activeDays := 0
					for d, dts := range dm {
						if dts < cut7 {
							delete(dm, d)
						} else {
							activeDays++
						}
					}
					if activeDays >= e.policy.R040MinSplitDaysIn7d {
						addRule("R040", "R040_REPEATED_SPLITTING_ACROSS_DAYS_7D", 100)
					}
				}
			}
		}
	}

	if score > 100 {
		score = 100
	}
	dec.Score = score
	dec.AlertEligible = false
	dec.AlertAction = wave1NoAlertAction
	dec.CooldownSuppressed = false
	if len(matchedSet) > 0 {
		dec.MatchedRules = make([]string, 0, len(matchedSet))
		for id := range matchedSet {
			dec.MatchedRules = append(dec.MatchedRules, id)
		}
		sort.Strings(dec.MatchedRules)
		dec.ReasonCodes = reasons
	}

	if score == 100 {
		senderDriven := matchedSet["R002"] || matchedSet["R014"] || matchedSet["R015"] || matchedSet["R017"] ||
			matchedSet["R019"] || matchedSet["R029"] || matchedSet["R006"] || matchedSet["R021"] ||
			matchedSet["R023"] || matchedSet["R024"] || matchedSet["R026"] || matchedSet["R007"] ||
			matchedSet["R018"] || matchedSet["R020"] || matchedSet["R032"] || matchedSet["R033"] ||
			matchedSet["R034"] || matchedSet["R036"] || matchedSet["R038"] || matchedSet["R039"] ||
			matchedSet["R040"] || matchedSet["C001"] || matchedSet["C002"] || matchedSet["C005"] || matchedSet["C007"]
		receiverDriven := matchedSet["R004"] || matchedSet["R022"] || matchedSet["R025"] || matchedSet["R028"] || matchedSet["R037"]

		alertEntity := sHash
		if alertEntity == "" || (receiverDriven && !senderDriven) {
			alertEntity = rHash
		}
		dec.AlertEntityHash = alertEntity
		if alertEntity != "" {
			// Escalating to an official Composite (C001/C002/C005/C007) uses a dedicated cooldown key
			// so a confirmed pass-through composite is never suppressed by an earlier inflow-only alert.
			cdKey := alertEntity
			for _, cid := range []string{"C001", "C002", "C005", "C007"} {
				if matchedSet[cid] {
					cdKey = cid + "|" + alertEntity
					break
				}
			}
			if prev, ok := e.lastAlertEpoch[cdKey]; ok && (ts-prev) < int64(e.policy.Wave1.EpisodeCooldownSeconds) {
				dec.CooldownSuppressed = true
				return dec
			}
			e.lastAlertEpoch[cdKey] = ts
		}
		dec.AlertEligible = true
		dec.AlertAction = wave1AlertAction
	}
	return dec
}
