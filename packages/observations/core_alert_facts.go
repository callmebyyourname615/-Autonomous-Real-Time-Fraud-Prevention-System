package observations

import (
	"fmt"
	"sort"
	"strings"
	"time"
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

		// Outgoing 60m per-round forensics, exact window span, destination bank counts & R018 bot cadence stats
		if rq := e.sOutRounds60m[sHash]; len(rq) > 0 {
			addInt("S_OUT_CNT60M", len(rq))
			outBankCnt := map[string]int{}
			for _, item := range rq {
				if item.member != "" {
					outBankCnt[item.member]++
				}
			}
			if len(outBankCnt) > 0 {
				add("OUT_BANKS60M", joinSortedCountMap(outBankCnt, 6))
			}
			firstTs := rq[0].ts
			lastTs := rq[len(rq)-1].ts
			add("S_WIN_START", time.Unix(firstTs, 0).In(wave1LaoZone).Format("15:04:05"))
			add("S_WIN_END", time.Unix(lastTs, 0).In(wave1LaoZone).Format("15:04:05"))
			if lastTs >= firstTs {
				addInt64("S_WIN_SPAN_SEC", lastTs-firstTs)
			}

			// Encode up to latest 10 sender rounds: roundNo@HH:MM:SS+gapSec>FROM->TO:lak
			startIdx := 0
			if len(rq) > 10 {
				startIdx = len(rq) - 10
			}
			rTokens := make([]string, 0, len(rq)-startIdx)
			for idx := startIdx; idx < len(rq); idx++ {
				gap := int64(0)
				if idx > 0 && rq[idx].ts >= rq[idx-1].ts {
					gap = rq[idx].ts - rq[idx-1].ts
				}
				clk := time.Unix(rq[idx].ts, 0).In(wave1LaoZone).Format("15:04:05")
				toM := rq[idx].member
				if toM == "" {
					toM = ev.ToMember
				}
				rTokens = append(rTokens, fmt.Sprintf("%d@%s+%ds>%s->%s:%d",
					idx+1, clk, gap, ev.FromMember, toM, rq[idx].minor/100))
			}
			if len(rTokens) > 0 {
				add("S_ROUNDS", strings.Join(rTokens, "|"))
			}
		}

		// R018 Bot / regular cadence 10-minute forensic breakdown (exact count, duration, avg/min/max gap in seconds)
		if bts := e.sRecentTs10m[sHash]; len(bts) >= 2 {
			cut10 := ts - 600
			var active10 []int64
			for _, tVal := range bts {
				if tVal >= cut10 {
					active10 = append(active10, tVal)
				}
			}
			if len(active10) >= 2 {
				span := active10[len(active10)-1] - active10[0]
				minGap := int64(1 << 60)
				maxGap := int64(0)
				var sumGap int64
				gaps := 0
				for i := 1; i < len(active10); i++ {
					g := active10[i] - active10[i-1]
					if g < 0 {
						g = 0
					}
					if g < minGap {
						minGap = g
					}
					if g > maxGap {
						maxGap = g
					}
					sumGap += g
					gaps++
				}
				addInt("BOT_CNT", len(active10))
				add("BOT_START", time.Unix(active10[0], 0).In(wave1LaoZone).Format("15:04:05"))
				add("BOT_END", time.Unix(active10[len(active10)-1], 0).In(wave1LaoZone).Format("15:04:05"))
				if span >= 0 {
					addInt64("BOT_SPAN_SEC", span)
				}
				if gaps > 0 {
					avgGap := int((sumGap + int64(gaps)/2) / int64(gaps))
					facts = append(facts,
						fmt.Sprintf("FACT:BOT_AVG_GAP=%d", avgGap),
						fmt.Sprintf("FACT:BOT_MIN_GAP=%d", minGap),
						fmt.Sprintf("FACT:BOT_MAX_GAP=%d", maxGap),
					)
				}
			}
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
		// Receiver 60m incoming per-round forensics & exact time span (for R004, R022, R025, R028, R037, A007)
		if iq := e.accInflow60m[rHash]; len(iq) > 0 {
			firstTs := iq[0].ts
			lastTs := iq[len(iq)-1].ts
			add("R_WIN_START", time.Unix(firstTs, 0).In(wave1LaoZone).Format("15:04:05"))
			add("R_WIN_END", time.Unix(lastTs, 0).In(wave1LaoZone).Format("15:04:05"))
			if lastTs >= firstTs {
				addInt64("R_WIN_SPAN_SEC", lastTs-firstTs)
			}
			startIdx := 0
			if len(iq) > 10 {
				startIdx = len(iq) - 10
			}
			rTokens := make([]string, 0, len(iq)-startIdx)
			for idx := startIdx; idx < len(iq); idx++ {
				gap := int64(0)
				if idx > 0 && iq[idx].ts >= iq[idx-1].ts {
					gap = iq[idx].ts - iq[idx-1].ts
				}
				clk := time.Unix(iq[idx].ts, 0).In(wave1LaoZone).Format("15:04:05")
				fromM := iq[idx].member
				if fromM == "" {
					fromM = ev.FromMember
				}
				rTokens = append(rTokens, fmt.Sprintf("%d@%s+%ds>%s->%s:%d",
					idx+1, clk, gap, fromM, ev.ToMember, iq[idx].minor/100))
			}
			if len(rTokens) > 0 {
				add("R_ROUNDS", strings.Join(rTokens, "|"))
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
