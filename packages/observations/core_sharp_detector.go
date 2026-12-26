package observations

import (
	"fmt"
	"math"
	"sort"
	"strings"
)

// Round LAK thresholds that structuring/smurfing actors commonly split just underneath (80%-99% band).
var smurfCeilingsLak = []int64{
	5_000_000,
	10_000_000,
	20_000_000,
	50_000_000,
	100_000_000,
}

type timedSmurf struct {
	ts      int64
	lak     int64
	ceiling int64
	member  string
}

// AdvancedSharpDetector adds Phase 3B + Phase 4B high-precision detection on top of Wave 1-3:
//  1. A003: Brand-new / cold-start account breaking Corridor x Day/Night peer ceiling + high velocity/novelty
//  2. A004: Near-threshold structuring (smurfing 80-99% below round LAK limits) & mid-size rapid mule bridge
//     (20M-99M LAK from >=3 senders across >=2 banks drained >=85% within 10 minutes)
type AdvancedSharpDetector struct {
	smurf30m map[string][]timedSmurf
}

func NewAdvancedSharpDetector() *AdvancedSharpDetector {
	return &AdvancedSharpDetector{
		smurf30m: map[string][]timedSmurf{},
	}
}

func (d *AdvancedSharpDetector) Prune(cutoffEpoch int64) {
	if d == nil {
		return
	}
	cut := cutoffEpoch - 1800
	for k, q := range d.smurf30m {
		if len(q) == 0 || q[len(q)-1].ts < cut {
			delete(d.smurf30m, k)
		}
	}
}

func nearSmurfCeiling(lak int64) int64 {
	for _, ceil := range smurfCeilingsLak {
		lo := (ceil * 80) / 100
		hi := ceil - 1 // strictly below the ceiling (e.g. 4.0M..4.999M below 5M, 80M..99.999M below 100M)
		if lak >= lo && lak <= hi {
			return ceil
		}
	}
	return 0
}

// EvaluateAdvancedSharp runs A003 (Cold-Start Corridor-Slot Peer Surge) and A004 (Smurfing / Rapid Mid-Size Bridge)
// strictly in ALERT_ONLY mode with 15-minute cooldown and rich Zero-PII FACT:* evidence tags.
func (e *Wave2Evaluator) EvaluateAdvancedSharp(
	det *AdvancedSharpDetector,
	ml *CoreIForestModel,
	ev Wave1Event,
	snap FeatureSnapshotRecord,
	dec Wave1Decision,
) Wave1Decision {
	if det == nil {
		return dec
	}
	ccy := strings.ToUpper(strings.TrimSpace(ev.Currency))
	if ccy != "LAK" || ev.AmountMinor <= 0 {
		return dec
	}
	isSuccess := ev.Result == "OK" && !ev.ShouldRevert
	txLao := ev.TxTime.In(wave1LaoZone)
	ts := txLao.Unix()
	lak := ev.AmountMinor / 100

	var sHash string
	if ev.FromMember != "" && ev.FromAccount != "" {
		sHash = EntityHash(ev.FromMember, ev.FromAccount)
	}
	if sHash == "" || e.w1.allowSenders[sHash] {
		return dec
	}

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

	// --- 1) A004a: Near-Threshold Structuring / Smurfing (4+ transfers in 30m sitting 80-99% under the same round LAK ceiling, total >= 30M LAK) ---
	if ceil := nearSmurfCeiling(lak); ceil > 0 && isSuccess {
		q := append(det.smurf30m[sHash], timedSmurf{ts: ts, lak: lak, ceiling: ceil, member: ev.ToMember})
		cut := ts - 1800
		i := 0
		for i < len(q) && q[i].ts < cut {
			i++
		}
		if i > 0 {
			q = q[i:]
		}
		det.smurf30m[sHash] = q

		sameCeilCnt := 0
		var sameCeilSum int64
		banks := map[string]struct{}{}
		for _, item := range q {
			if item.ceiling == ceil {
				sameCeilCnt++
				sameCeilSum += item.lak
				if item.member != "" {
					banks[item.member] = struct{}{}
				}
			}
		}
		if sameCeilCnt >= 4 && sameCeilSum >= 30_000_000 {
			pts := 60
			if sameCeilCnt >= 6 || sameCeilSum >= 100_000_000 || len(banks) >= 3 {
				pts = 100
			}
			addRule("A004", "A004_SMURFING_BELOW_THRESHOLD", pts)
			reasons = append(reasons,
				fmt.Sprintf("FACT:SMURF_CNT=%d", sameCeilCnt),
				fmt.Sprintf("FACT:SMURF_CEIL=%d", ceil),
				fmt.Sprintf("FACT:SMURF_LAK=%d", sameCeilSum),
			)
			if len(banks) > 0 {
				reasons = append(reasons, "FACT:SMURF_BANKS="+joinSortedLimited(banks, 6))
			}
		}
	}

	// --- 2) A004b: Rapid Mid-Size Cross-Bank Mule Bridge (20M..99M LAK from >=3 senders & >=2 banks drained >=85% within 10 minutes!) ---
	if isSuccess {
		inList := e.accInflow60m[sHash]
		if len(inList) >= 3 {
			cut10m := ts - 600
			var in10m int64
			senders10 := map[string]struct{}{}
			banks10 := map[string]int{}
			for k := len(inList) - 1; k >= 0 && inList[k].ts >= cut10m; k-- {
				in10m += inList[k].minor
				if inList[k].sender != "" {
					senders10[inList[k].sender] = struct{}{}
				}
				if inList[k].member != "" {
					banks10[inList[k].member]++
				}
			}
			out15m := e.accOutflowSum15m[sHash]
			if in10m >= 20_000_000*100 && len(senders10) >= 3 && len(banks10) >= 2 && out15m*100 >= in10m*85 {
				addRule("A004", "A004_RAPID_CROSS_BANK_MULE_BRIDGE_10M", 100)
				pct := int((out15m * 100) / in10m)
				if pct > 100 {
					pct = 100
				}
				reasons = append(reasons,
					fmt.Sprintf("FACT:BRIDGE_IN_LAK=%d", in10m/100),
					fmt.Sprintf("FACT:BRIDGE_OUT_LAK=%d", out15m/100),
					fmt.Sprintf("FACT:BRIDGE_PCT=%d", pct),
					fmt.Sprintf("FACT:BRIDGE_SEND=%d", len(senders10)),
					"FACT:BRIDGE_BANKS="+joinSortedCountMap(banks10, 6),
				)
			}
		}
	}

	// --- 3) A003: Cold-Start Brand-New Account Breaking Corridor x Time-Slot Peer Ceiling ---
	// Catches newly opened mule/scam accounts (no 21-day baseline yet!) executing extreme corridor-slot transfers
	// paired with velocity, night hours, or fan-out.
	if ml != nil && snap.SenderHasBaseline == 0 && lak >= 50_000_000 {
		slot := "DAY"
		if snap.IsNightHour == 1 {
			slot = "NIGHT"
		}
		ckSlot := ev.FromMember + "->" + ev.ToMember + "|" + slot
		cs, ok := ml.CorridorSlotStats[ckSlot]
		if !ok {
			cs, ok = ml.CorridorStats[ev.FromMember+"->"+ev.ToMember]
		}
		if ok && cs.Count >= 15 && snap.LogAmountLak > cs.Median {
			z := 0.6745 * (snap.LogAmountLak - cs.Median) / math.Max(0.08, cs.MAD)
			if z >= 4.5 && (snap.IsNightHour == 1 || snap.TxCnt300s >= 4 || snap.DistinctRecv5m >= 3 || dec.Score >= 50) {
				pts := 50
				if z >= 5.5 && snap.IsNightHour == 1 && lak >= 100_000_000 {
					pts = 100
				}
				addRule("A003", "A003_COLD_START_CORRIDOR_PEER_SURGE", pts)
				reasons = append(reasons,
					fmt.Sprintf("FACT:PEER_Z=%.1f", z),
					"FACT:PEER_SLOT="+slot,
				)
			}
		}
	}

	if !changed {
		return dec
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
		cdKey := "SHARP|" + sHash
		if prev, ok := e.lastAlertEpoch[cdKey]; ok && (ts-prev) < int64(e.policy.Wave1.EpisodeCooldownSeconds) {
			dec.CooldownSuppressed = true
		} else {
			e.lastAlertEpoch[cdKey] = ts
			dec.AlertEntityHash = sHash
			dec.AlertEligible = true
			dec.AlertAction = wave1AlertAction
		}
	}
	return dec
}
