package observations

import (
	"fmt"
	"sort"
	"strings"
)

// AppendAlertFactCodes enriches an eligible Wave1Decision's ReasonCodes with compact,
// strictly Zero-PII live incident facts (counts, LAK totals, member bank codes — zero account PII)
// so WhatsApp & Portal alerts can display exact real-time details (e.g. which banks, how many tx/senders).
func (e *Wave2Evaluator) AppendAlertFactCodes(ev Wave1Event, dec Wave1Decision, graph *CoreGraphRiskModel) Wave1Decision {
	if !dec.AlertEligible || len(dec.MatchedRules) == 0 {
		return dec
	}
	ts := ev.TxTime.In(wave1LaoZone).Unix()
	var sHash, rHash string
	if ev.FromMember != "" && ev.FromAccount != "" {
		sHash = EntityHash(ev.FromMember, ev.FromAccount)
	}
	if ev.ToMember != "" && ev.ToAccount != "" {
		rHash = EntityHash(ev.ToMember, ev.ToAccount)
	}

	facts := make([]string, 0, 14)
	add := func(k, v string) {
		if v != "" {
			facts = append(facts, "FACT:"+k+"="+v)
		}
	}
	addInt := func(k string, v int) {
		if v > 0 {
			facts = append(facts, fmt.Sprintf("FACT:%s=%d", k, v))
		}
	}
	addInt64 := func(k string, v int64) {
		if v > 0 {
			facts = append(facts, fmt.Sprintf("FACT:%s=%d", k, v))
		}
	}

	// Sender-side live facts (velocity, 5m/60m totals, recipients, destination banks, pass-through)
	if sHash != "" {
		addInt("TX60S", len(e.w1.s60[sHash]))
		addInt("TX300S", len(e.w1.s300[sHash]))
		addInt("TX3600S", len(e.sTx60m[sHash]))
		addInt64("AMT5M_LAK", e.w1.sAmtSum[sHash]/100)
		addInt("RECV5M", len(e.w1.sFanoutAllCnt[sHash]))
		addInt("RECV5M_P2P", len(e.w1.sFanoutP2PCnt[sHash]))
		addInt("RECV60M", len(e.accOutflowRcvCnt[sHash]))
		addInt("NEW_RECV60M", len(e.sNewRcvCnt[sHash]))
		addInt("ABUSE5M", len(e.w1.sAbuse300[sHash]))

		// Outgoing destination banks in 15m (and 5m)
		if qs := e.sSplit15m[sHash]; len(qs) > 0 {
			b5 := map[string]struct{}{}
			b15 := map[string]struct{}{}
			var sum15 int64
			for _, item := range qs {
				if item.member != "" {
					b15[item.member] = struct{}{}
					if item.ts >= ts-300 {
						b5[item.member] = struct{}{}
					}
				}
				sum15 += item.minor
			}
			if len(b5) > 0 {
				add("OUT_BANKS5M", joinSortedLimited(b5, 6))
			}
			if len(b15) > 0 {
				add("OUT_BANKS15M", joinSortedLimited(b15, 6))
				addInt64("SPLIT15M_LAK", sum15/100)
			}
		}

		// Repeated exact amount count in 10m (R036)
		if qa := e.sAmt10m[sHash]; len(qa) > 1 && ev.AmountMinor > 0 {
			same := 0
			for _, item := range qa {
				if item.minor == ev.AmountMinor {
					same++
				}
			}
			if same >= 2 {
				addInt("REPEAT10M", same)
			}
		}

		// Sender's pass-through inflows vs outflows (R006, R021, R023, R024, R026, C001, C007)
		sIn60 := e.accInflowSum60m[sHash] / 100
		sOut60 := e.accOutflowSum60m[sHash] / 100
		sOut15 := e.accOutflowSum15m[sHash] / 100
		addInt64("S_IN60M_LAK", sIn60)
		addInt64("S_OUT60M_LAK", sOut60)
		addInt64("S_OUT15M_LAK", sOut15)
		if sIn60 > 0 && sOut60 > 0 {
			pct := int((sOut60 * 100) / sIn60)
			if pct > 100 {
				pct = 100
			}
			addInt("OUT_PCT", pct)
		}
		if len(e.accInflowSenders[sHash]) > 0 {
			addInt("S_INSEND60M", len(e.accInflowSenders[sHash]))
		}
		if len(e.accInflowMembers[sHash]) > 0 {
			add("S_INBANKS", joinSortedCountMap(e.accInflowMembers[sHash], 6))
		}

		// Baseline ratios (R005, C002, A001, A002)
		if med := e.w1.frozenMedians[sHash]; med > 0 && ev.AmountMinor > 0 {
			addInt64("MEDIAN_LAK", med/100)
			if ratio := int(ev.AmountMinor / med); ratio >= 2 {
				addInt("RATIO_MED", ratio)
			}
		}
		if e.fpV2 != nil {
			if p95 := e.fpV2.SenderP95[sHash]; p95 > 0 && ev.AmountMinor > 0 {
				if ratio := int(ev.AmountMinor / p95); ratio >= 2 {
					addInt("RATIO_P95", ratio)
				}
			}
		}
	}

	// Receiver-side live facts (R004, R022, R025, R028, R037)
	if rHash != "" {
		sendP2P := len(e.w1.rFaninP2PCnt[rHash])
		sendAll := len(e.accInflowSenders[rHash])
		if sendP2P > sendAll {
			sendAll = sendP2P
		}
		addInt("R_SEND60M", sendAll)
		addInt("R_TX60M", len(e.accInflow60m[rHash]))
		addInt64("R_IN60M_LAK", e.accInflowSum60m[rHash]/100)
		if len(e.accInflowMembers[rHash]) > 0 {
			addInt("R_BANKCNT", len(e.accInflowMembers[rHash]))
			add("R_INBANKS", joinSortedCountMap(e.accInflowMembers[rHash], 6))
		}
		if med := e.frozenRecvMedians[rHash]; med > 0 && e.accInflowSum60m[rHash] > 0 {
			if ratio := int(e.accInflowSum60m[rHash] / med); ratio >= 2 {
				addInt("R_RATIO_MED", ratio)
			}
		}
	}

	// Graph risk facts (R008, R043, R045, C004)
	if graph != nil {
		if n, ok := graph.Lookup(sHash); ok {
			addInt("G_SEEDS", n.LinkedSeeds)
			addInt("G_HOP", n.MinHop)
		} else if n, ok := graph.Lookup(rHash); ok {
			addInt("G_SEEDS", n.LinkedSeeds)
			addInt("G_HOP", n.MinHop)
		}
	}

	// Compliance result code for R017
	if ev.Result != "" && ev.Result != "OK" {
		cleanRes := strings.ReplaceAll(strings.TrimSpace(ev.Result), " ", "_")
		if len(cleanRes) > 40 {
			cleanRes = cleanRes[:40]
		}
		add("RESULT", cleanRes)
	}

	if len(facts) > 0 {
		dec.ReasonCodes = append(append([]string{}, dec.ReasonCodes...), facts...)
	}
	return dec
}

func joinSortedLimited(m map[string]struct{}, limit int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		if k != "" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	if len(keys) > limit {
		extra := len(keys) - limit
		return strings.Join(keys[:limit], ",") + fmt.Sprintf("+%d", extra)
	}
	return strings.Join(keys, ",")
}

func joinSortedCountMap(m map[string]int, limit int) string {
	type kv struct {
		k string
		v int
	}
	list := make([]kv, 0, len(m))
	for k, v := range m {
		if k != "" && v > 0 {
			list = append(list, kv{k: k, v: v})
		}
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].v != list[j].v {
			return list[i].v > list[j].v
		}
		return list[i].k < list[j].k
	})
	parts := make([]string, 0, len(list))
	for i, item := range list {
		if i >= limit {
			parts = append(parts, fmt.Sprintf("+%d", len(list)-limit))
			break
		}
		parts = append(parts, fmt.Sprintf("%s(%d)", item.k, item.v))
	}
	return strings.Join(parts, ",")
}
