package observations

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"time"
)

const (
	Wave3RulesContract  = "lmps-wave3-rules-v1"
	Wave3PolicyContract = "lmps-wave3-policy-v1"
)

// Wave3Policy holds explicit, reviewed candidate thresholds for the 8 Wave 3 official Plan rules:
// Inquiry rules (R016, R046, R047, R048) + Off-Path Graph rules (R041, R042, R044, C006).
// Combined with Wave 1 (11) + Wave 2 (22), this brings total runnable official Plan rules to 41/58.
type Wave3Policy struct {
	SchemaVersion             string   `json:"schemaVersion"`
	Version                   string   `json:"version"`
	EvidenceRef               string   `json:"evidenceRef"`
	Purpose                   string   `json:"purpose"`
	Members                   []string `json:"members"`
	EpisodeCooldownSeconds    int      `json:"episodeCooldownSeconds"`
	AllowlistedSenderHashes   []string `json:"allowlistedSenderHashes"`
	AllowlistedReceiverHashes []string `json:"allowlistedReceiverHashes"`

	// Inquiry stream rules (R016, R046, R047, R048)
	R016MinInquiries5m          int   `json:"r016MinInquiries5m"`
	R016SoloMinInquiries5m      int   `json:"r016SoloMinInquiries5m"`
	R046P2PMinAccounts5m        int   `json:"r046P2pMinAccounts5m"`
	R046AllMinAccounts5m        int   `json:"r046AllMinAccounts5m"`
	R046SoloMinAccounts5m       int   `json:"r046SoloMinAccounts5m"`
	R047WindowSeconds           int   `json:"r047WindowSeconds"`
	R047MinProbedAccounts5m     int   `json:"r047MinProbedAccounts5m"`
	R047SoloMinProbedAccounts5m int   `json:"r047SoloMinProbedAccounts5m"`
	R047MinTransferLak          int64 `json:"r047MinTransferLak"`
	R048MinErrors5m             int   `json:"r048MinErrors5m"`
	R048SoloMinErrors5m         int   `json:"r048SoloMinErrors5m"`
	R048OutageDistinctSenders60s int  `json:"r048OutageDistinctSenders60s"`
	R048LawBlockedAlert         bool  `json:"r048LawBlockedAlert"`

	// Off-path Graph rules (R041, R042, R044, C006)
	GraphMinLak           int64 `json:"graphMinLak"`
	R041WindowSeconds     int   `json:"r041WindowSeconds"`
	R041MinLak            int64 `json:"r041MinLak"`
	C006MaxCycleSeconds   int   `json:"c006MaxCycleSeconds"`
	C006MinLak            int64 `json:"c006MinLak"`
	C006AmountTolerancePct int64 `json:"c006AmountTolerancePct"`
	R042MinHops           int   `json:"r042MinHops"`
	R042MaxHopGapSeconds  int   `json:"r042MaxHopGapSeconds"`
	R042MaxChainSeconds   int   `json:"r042MaxChainSeconds"`
	R042MinLak            int64 `json:"r042MinLak"`
	R042SoloMinLak        int64 `json:"r042SoloMinLak"`
	R042MinRetentionPct   int64 `json:"r042MinRetentionPct"`
	R044MinEdgeLak        int64 `json:"r044MinEdgeLak"`
	R044MinGroupNodes     int   `json:"r044MinGroupNodes"`
	R044MinGroupEdges     int   `json:"r044MinGroupEdges"`
	R044MinGroupLak       int64 `json:"r044MinGroupLak"`
}

func ParseWave3Policy(data []byte) (*Wave3Policy, string, error) {
	if len(data) == 0 || len(data) > 262144 {
		return nil, "", failure("WAVE3_POLICY_SIZE_INVALID")
	}
	var p Wave3Policy
	if err := decodeClosed(data, &p, true); err != nil {
		return nil, "", failure("WAVE3_POLICY_INVALID")
	}
	if p.SchemaVersion != Wave3PolicyContract || !namePattern.MatchString(p.Version) ||
		strings.TrimSpace(p.EvidenceRef) == "" || len(p.EvidenceRef) > 256 ||
		(p.Purpose != "CANDIDATE_REVIEW_ONLY" && p.Purpose != "SYNTHETIC_TEST_ONLY") ||
		len(p.Members) < 1 || len(p.Members) > 100 ||
		p.EpisodeCooldownSeconds < 60 || p.EpisodeCooldownSeconds > 86400 ||
		p.R016MinInquiries5m < 3 || p.R016SoloMinInquiries5m < p.R016MinInquiries5m ||
		p.R046P2PMinAccounts5m < 3 || p.R046AllMinAccounts5m < p.R046P2PMinAccounts5m || p.R046SoloMinAccounts5m < p.R046AllMinAccounts5m ||
		p.R047WindowSeconds < 30 || p.R047WindowSeconds > 3600 ||
		p.R047MinProbedAccounts5m < 2 || p.R047SoloMinProbedAccounts5m < p.R047MinProbedAccounts5m || p.R047MinTransferLak <= 0 ||
		p.R048MinErrors5m < 2 || p.R048SoloMinErrors5m < p.R048MinErrors5m || p.R048OutageDistinctSenders60s < 3 ||
		p.GraphMinLak <= 0 ||
		p.R041WindowSeconds < 60 || p.R041WindowSeconds > 86400 || p.R041MinLak < p.GraphMinLak ||
		p.C006MaxCycleSeconds < 60 || p.C006MaxCycleSeconds > p.R041WindowSeconds || p.C006MinLak < p.GraphMinLak ||
		p.C006AmountTolerancePct < 1 || p.C006AmountTolerancePct > 50 ||
		p.R042MinHops < 3 || p.R042MaxHopGapSeconds < 60 || p.R042MaxChainSeconds < p.R042MaxHopGapSeconds ||
		p.R042MinLak < p.GraphMinLak || p.R042SoloMinLak < p.R042MinLak ||
		p.R042MinRetentionPct < 50 || p.R042MinRetentionPct > 100 ||
		p.R044MinEdgeLak < p.GraphMinLak || p.R044MinGroupNodes < 3 || p.R044MinGroupEdges < p.R044MinGroupNodes || p.R044MinGroupLak < p.R044MinEdgeLak {
		return nil, "", failure("WAVE3_POLICY_INVALID")
	}
	for _, h := range append(append([]string{}, p.AllowlistedSenderHashes...), p.AllowlistedReceiverHashes...) {
		if !validWitness(h) {
			return nil, "", failure("WAVE3_POLICY_ALLOWLIST_HASH_INVALID")
		}
	}
	sum := sha256.Sum256(data)
	return &p, hex.EncodeToString(sum[:]), nil
}

// Wave3InquiryEvent represents a chronological inquiry event (UTC+7 txtime).
type Wave3InquiryEvent struct {
	SourceID    string
	TxTime      time.Time
	RequestTime string
	Reference   string
	FromMember  string
	FromAccount string
	ToMember    string
	ToAccount   string
	Result      string
	AccountCcy  string
	QRType      string
}

// Wave3TransferEvent extends Wave1Event with Reference and OriginalReference
// for R047 reference-tampering checks and C006 reversal/resettle exclusion.
type Wave3TransferEvent struct {
	Wave1Event
	Reference         string
	OriginalReference string
}

// Wave3Decision extends Wave1Decision with off-path graph snapshot age transparency.
type Wave3Decision struct {
	Wave1Decision
	GraphSnapshotAgeSeconds int64 `json:"graphSnapshotAgeSeconds,omitempty"`
}

type refInqRecord struct {
	ts         int64
	sHash      string
	rHash      string
	accountCcy string
}

type timedCcy struct {
	ts  int64
	ccy string
}

type graphEdge struct {
	ts    int64
	dst   string
	minor int64
}

type chainState struct {
	ts      int64
	rootTS  int64
	minor   int64
	hops    int
	visited [6]string
	vLen    int
}

type dailyEdgeAgg struct {
	src    string
	dst    string
	volume int64
	lastTS int64
}

// Wave3Evaluator evaluates the 8 Wave 3 official Plan rules (Inquiry: R016, R046, R047, R048;
// Off-path Graph: R041, R042, R044, C006) in bounded memory with bank-outage circuit breaking.
type Wave3Evaluator struct {
	policy         *Wave3Policy
	memberSet      map[string]bool
	allowSenders   map[string]bool
	allowReceivers map[string]bool

	// Inquiry state (R016, R046, R047, R048)
	sInq5m            map[string][]int64
	sInqAll5m         map[string][]timedKey
	sInqAllCnt        map[string]map[string]int
	sInqP2P5m         map[string][]timedKey
	sInqP2PCnt        map[string]map[string]int
	sInqErr5m         map[string][]int64
	bankOutage60s     map[string][]timedKey
	bankOutageCnt     map[string]map[string]int
	inqByRef          map[string]refInqRecord
	pairInqCcy        map[string]timedCcy
	sInqForR047       map[string][]timedKey
	sInqForR047Cnt    map[string]map[string]int

	// Rolling transfer graph state (R041, R042, C006)
	graphOut map[string][]graphEdge
	inChain  map[string][]chainState

	// Daily off-path graph batch accumulator (R044)
	dailyEdges map[string]*dailyEdgeAgg

	// Unified cooldown & diagnostic counters (strictly Zero-PII)
	lastAlertEpoch         map[string]int64
	inqTransferRefMatches  int64
	bankOutageSuppressions int64
	graphEdgesIndexed      int64
	graphNodeRoles         map[string]uint8 // bit 1 = sender, bit 2 = receiver (edges >= graphMinLak)
}

func NewWave3Evaluator(policy *Wave3Policy) *Wave3Evaluator {
	e := &Wave3Evaluator{
		policy:         policy,
		memberSet:      make(map[string]bool, len(policy.Members)),
		allowSenders:   make(map[string]bool, len(policy.AllowlistedSenderHashes)),
		allowReceivers: make(map[string]bool, len(policy.AllowlistedReceiverHashes)),
		sInq5m:         map[string][]int64{},
		sInqAll5m:      map[string][]timedKey{},
		sInqAllCnt:     map[string]map[string]int{},
		sInqP2P5m:      map[string][]timedKey{},
		sInqP2PCnt:     map[string]map[string]int{},
		sInqErr5m:      map[string][]int64{},
		bankOutage60s:  map[string][]timedKey{},
		bankOutageCnt:  map[string]map[string]int{},
		inqByRef:       map[string]refInqRecord{},
		pairInqCcy:     map[string]timedCcy{},
		sInqForR047:    map[string][]timedKey{},
		sInqForR047Cnt: map[string]map[string]int{},
		graphOut:       map[string][]graphEdge{},
		inChain:        map[string][]chainState{},
		dailyEdges:     map[string]*dailyEdgeAgg{},
		lastAlertEpoch: map[string]int64{},
		graphNodeRoles: map[string]uint8{},
	}
	for _, m := range policy.Members {
		e.memberSet[m] = true
	}
	for _, h := range policy.AllowlistedSenderHashes {
		e.allowSenders[h] = true
	}
	for _, h := range policy.AllowlistedReceiverHashes {
		e.allowReceivers[h] = true
	}
	return e
}

func isWave3NonSuccessInquiry(res string) bool {
	u := strings.ToUpper(strings.TrimSpace(res))
	return u != "" && u != "OK" && u != "SUCCESS" && u != "00"
}

func isWave3InfraOutageCode(res string) bool {
	u := strings.ToUpper(strings.TrimSpace(res))
	for _, tok := range []string{
		"TEMPORARY_DOWN", "ITMX", "TIMEOUT", "EXPIRE",
		"UNAVAILABLE", "PROCESSING", "BEING_PROCESS", "CONNECTION", "NETWORK",
		"INTERNAL_ERROR", "ALREADY PAID", "ALREADY_PAID",
		"FULLNAME IS NOT ENGLISH", "QR_NOT_FOUND", "BARCODE DOES NOT EXIST", "QR_PAYMENT_INACTIVE",
	} {
		if strings.Contains(u, tok) {
			return true
		}
	}
	return false
}

func wave3Similar2(a, b, tolPct int64) bool {
	lo, hi := a, b
	if lo > hi {
		lo, hi = hi, lo
	}
	return hi > 0 && lo*100 >= hi*(100-tolPct)
}

func wave3Similar3(a, b, c, tolPct int64) bool {
	lo, hi := a, a
	for _, v := range []int64{b, c} {
		if v < lo {
			lo = v
		}
		if v > hi {
			hi = v
		}
	}
	return hi > 0 && lo*100 >= hi*(100-tolPct)
}

func (e *Wave3Evaluator) applyCooldown(ts int64, alertEntity string, matched map[string]bool) (bool, bool) {
	if alertEntity == "" {
		return true, false
	}
	cdKey := alertEntity
	if matched["C006"] {
		cdKey = "C006|" + alertEntity
	} else if matched["R047"] {
		cdKey = "R047|" + alertEntity
	} else if matched["R044"] {
		cdKey = "R044|" + alertEntity
	}
	if prev, ok := e.lastAlertEpoch[cdKey]; ok && (ts-prev) < int64(e.policy.EpisodeCooldownSeconds) {
		return false, true
	}
	e.lastAlertEpoch[cdKey] = ts
	return true, false
}

// EvaluateInquiry processes one chronological inquiry event for R016, R046, R048 and feeds R047 state.
func (e *Wave3Evaluator) EvaluateInquiry(ev Wave3InquiryEvent) Wave3Decision {
	dec := Wave3Decision{Wave1Decision: Wave1Decision{AlertAction: wave1NoAlertAction, BlockingEnabled: false, ProductionReady: false}}
	if !e.memberSet[ev.FromMember] && !e.memberSet[ev.ToMember] {
		return dec
	}
	ts := ev.TxTime.In(wave1LaoZone).Unix()
	isP2P := ev.QRType == "" || ev.QRType == `\N`
	res := strings.TrimSpace(ev.Result)
	accCcy := strings.ToUpper(strings.TrimSpace(ev.AccountCcy))

	var sHash, rHash string
	if ev.FromMember != "" && ev.FromAccount != "" {
		sHash = EntityHash(ev.FromMember, ev.FromAccount)
	}
	if ev.ToMember != "" && ev.ToAccount != "" {
		rHash = EntityHash(ev.ToMember, ev.ToAccount)
	}
	sAllowed := sHash != "" && e.allowSenders[sHash]

	// Feed R047 inquiry correlation caches (bounded TTL pruned in Prune / periodic cleanup).
	if sHash != "" && rHash != "" {
		if ev.Reference != "" {
			e.inqByRef[ev.Reference] = refInqRecord{ts: ts, sHash: sHash, rHash: rHash, accountCcy: accCcy}
		}
		if res == "OK" && accCcy != "" {
			e.pairInqCcy[sHash+"|"+rHash] = timedCcy{ts: ts, ccy: accCcy}
		}
		e.sInqForR047[sHash], e.sInqForR047Cnt[sHash] = appendWindowKey(
			e.sInqForR047[sHash], e.sInqForR047Cnt[sHash], ts, rHash, int64(e.policy.R047WindowSeconds),
		)
	}

	// Dynamic destination bank outage circuit breaker (60s rolling distinct failing senders per tomember).
	bankOutageActive := false
	if isWave3NonSuccessInquiry(res) && ev.ToMember != "" && sHash != "" {
		e.bankOutage60s[ev.ToMember], e.bankOutageCnt[ev.ToMember] = appendWindowKey(
			e.bankOutage60s[ev.ToMember], e.bankOutageCnt[ev.ToMember], ts, sHash, 60,
		)
		if len(e.bankOutageCnt[ev.ToMember]) >= e.policy.R048OutageDistinctSenders60s {
			bankOutageActive = true
		}
	}

	score := 0
	matched := map[string]bool{}
	reasons := make([]string, 0, 4)
	addRule := func(id, reason string, pts int) {
		if !matched[id] {
			matched[id] = true
			score += pts
		}
		if reason != "" {
			reasons = append(reasons, reason)
		}
	}

	if sHash != "" {
		// R016: Frequent inquiries by sender in 5m
		q5 := appendWindowInt(e.sInq5m[sHash], ts, 300)
		e.sInq5m[sHash] = q5
		if !sAllowed {
			if len(q5) >= e.policy.R016SoloMinInquiries5m {
				addRule("R016", "R016_EXTREME_INQUIRY_BURST_5M", 100)
			} else if len(q5) >= e.policy.R016MinInquiries5m {
				addRule("R016", "R016_FREQUENT_INQUIRIES_5M", 50)
			}
		}

		// R046: Inquiries across many distinct accounts in 5m (account enumeration)
		if rHash != "" {
			qAll, cAll := appendWindowKey(e.sInqAll5m[sHash], e.sInqAllCnt[sHash], ts, rHash, 300)
			e.sInqAll5m[sHash], e.sInqAllCnt[sHash] = qAll, cAll
			var p2pCnt int
			if isP2P {
				qP, cP := appendWindowKey(e.sInqP2P5m[sHash], e.sInqP2PCnt[sHash], ts, rHash, 300)
				e.sInqP2P5m[sHash], e.sInqP2PCnt[sHash] = qP, cP
				p2pCnt = len(cP)
			}
			if !sAllowed {
				if len(cAll) >= e.policy.R046SoloMinAccounts5m {
					addRule("R046", "R046_EXTREME_ACCOUNT_ENUMERATION_5M", 100)
				} else if isP2P && p2pCnt >= e.policy.R046P2PMinAccounts5m {
					addRule("R046", "R046_P2P_INQUIRIES_ACROSS_ACCOUNTS_5M", 60)
				} else if len(cAll) >= e.policy.R046AllMinAccounts5m {
					addRule("R046", "R046_ALL_INQUIRIES_ACROSS_ACCOUNTS_5M", 60)
				}
			}
		}

		// R048: Repeated inquiry errors (excluding infra/ITMX outages and active destination-bank outages)
		if e.policy.R048LawBlockedAlert && res == "ACCOUNT_BLOCKED_BY_LAW" {
			addRule("R048", "R048_INQUIRY_ACCOUNT_BLOCKED_BY_LAW", 100)
		} else if isWave3NonSuccessInquiry(res) && !isWave3InfraOutageCode(res) {
			if bankOutageActive {
				e.bankOutageSuppressions++
			} else if !sAllowed {
				qe := appendWindowInt(e.sInqErr5m[sHash], ts, 300)
				e.sInqErr5m[sHash] = qe
				if len(qe) >= e.policy.R048SoloMinErrors5m {
					addRule("R048", "R048_SEVERE_INQUIRY_ERROR_BURST_5M", 100)
				} else if len(qe) >= e.policy.R048MinErrors5m {
					addRule("R048", "R048_REPEATED_INQUIRY_ERRORS_5M", 50)
				}
			}
		}
	}

	if score > 100 {
		score = 100
	}
	dec.Score = score
	if len(matched) > 0 {
		dec.MatchedRules = make([]string, 0, len(matched))
		for id := range matched {
			dec.MatchedRules = append(dec.MatchedRules, id)
		}
		sort.Strings(dec.MatchedRules)
		dec.ReasonCodes = reasons
	}
	if score == 100 {
		dec.AlertEntityHash = sHash
		eligible, suppressed := e.applyCooldown(ts, sHash, matched)
		dec.AlertEligible = eligible
		dec.CooldownSuppressed = suppressed
		if eligible {
			dec.AlertAction = wave1AlertAction
		}
	}
	return dec
}

// EvaluateTransfer processes one chronological transfer event for R047 (inquiry-vs-transfer mismatch)
// and rolling graph rules R041, R042, C006, while recording daily edges for off-path R044.
func (e *Wave3Evaluator) EvaluateTransfer(ev Wave3TransferEvent) Wave3Decision {
	dec := Wave3Decision{Wave1Decision: Wave1Decision{AlertAction: wave1NoAlertAction, BlockingEnabled: false, ProductionReady: false}}
	if !e.memberSet[ev.FromMember] && !e.memberSet[ev.ToMember] {
		return dec
	}
	ts := ev.TxTime.In(wave1LaoZone).Unix()
	ccy := strings.ToUpper(strings.TrimSpace(ev.Currency))
	isP2P := ev.QRType == "" || ev.QRType == `\N`
	isSuccess := ev.Result == "OK" && !ev.ShouldRevert && ev.OriginalReference == ""

	var sHash, rHash string
	if ev.FromMember != "" && ev.FromAccount != "" {
		sHash = EntityHash(ev.FromMember, ev.FromAccount)
	}
	if ev.ToMember != "" && ev.ToAccount != "" {
		rHash = EntityHash(ev.ToMember, ev.ToAccount)
	}
	sAllowed := sHash != "" && e.allowSenders[sHash]
	rAllowed := rHash != "" && e.allowReceivers[rHash]

	score := 0
	matched := map[string]bool{}
	reasons := make([]string, 0, 4)
	addRule := func(id, reason string, pts int) {
		if !matched[id] {
			matched[id] = true
			score += pts
		}
		if reason != "" {
			reasons = append(reasons, reason)
		}
	}

	// --- R047: Recipient mismatch between inquiry and transfer ---
	r047Win := int64(e.policy.R047WindowSeconds)
	if sHash != "" && rHash != "" {
		// 1. Exact reference recipient tampering (always evaluated, even for allowlisted senders)
		if ev.Reference != "" {
			if rec, ok := e.inqByRef[ev.Reference]; ok && (ts-rec.ts) <= r047Win && (ts-rec.ts) >= -60 {
				e.inqTransferRefMatches++
				if rec.sHash == sHash && rec.rHash != rHash {
					addRule("R047", "R047_REFERENCE_RECIPIENT_MISMATCH", 100)
				}
			}
		}
		// 2. Probed >= K distinct accounts then immediately diverted high-value P2P transfer to an uninquired account
		if !sAllowed && isP2P && ccy == "LAK" && ev.AmountMinor >= e.policy.R047MinTransferLak*100 {
			if q := e.sInqForR047[sHash]; len(q) > 0 {
				cut := ts - r047Win
				cnt := e.sInqForR047Cnt[sHash]
				i := 0
				for i < len(q) && q[i].ts < cut {
					old := q[i].key
					cnt[old]--
					if cnt[old] <= 0 {
						delete(cnt, old)
					}
					i++
				}
				if i > 0 {
					q = q[i:]
					e.sInqForR047[sHash] = q
				}
				if len(cnt) >= e.policy.R047SoloMinProbedAccounts5m && cnt[rHash] == 0 {
					addRule("R047", "R047_UNINQUIRED_P2P_AFTER_MASS_PROBES", 100)
				} else if len(cnt) >= e.policy.R047MinProbedAccounts5m && cnt[rHash] == 0 {
					addRule("R047", "R047_UNINQUIRED_P2P_AFTER_PROBES", 60)
				}
			}
			// 3. Currency mismatch against recent OK inquiry for the exact same receiver
			if tc, ok := e.pairInqCcy[sHash+"|"+rHash]; ok && (ts-tc.ts) <= r047Win && tc.ccy != "" && tc.ccy != ccy {
				addRule("R047", "R047_INQUIRY_CCY_MISMATCH", 40)
			}
		}
	}

	// --- GRAPH RULES (R041, R042, C006 + R044 daily accumulator) ---
	// Strictly successful, non-reversed, non-resettled LAK transfers >= graphMinLak between distinct accounts.
	if isSuccess && ccy == "LAK" && ev.AmountMinor >= e.policy.GraphMinLak*100 && sHash != "" && rHash != "" && sHash != rHash {
		e.graphEdgesIndexed++
		e.graphNodeRoles[sHash] |= 1
		e.graphNodeRoles[rHash] |= 2
		// Record into daily off-path graph accumulator for R044 (skip allowlisted hubs)
		if !sAllowed && !rAllowed && ev.AmountMinor >= e.policy.R044MinEdgeLak*100 {
			ek := sHash + "|" + rHash
			agg := e.dailyEdges[ek]
			if agg == nil {
				agg = &dailyEdgeAgg{src: sHash, dst: rHash}
				e.dailyEdges[ek] = agg
			}
			agg.volume += ev.AmountMinor
			if ts > agg.lastTS {
				agg.lastTS = ts
			}
		}

		// R041 & C006: Circular flow (2-hop A->B->A and 3-hop A->B->C->A), strictly excluding reversals.
		r041Win := int64(e.policy.R041WindowSeconds)
		r041Min := e.policy.R041MinLak * 100
		c006Win := int64(e.policy.C006MaxCycleSeconds)
		c006Min := e.policy.C006MinLak * 100

		if !sAllowed && !rAllowed && ev.AmountMinor >= r041Min {
			// Prune outgoing edges from rHash (potential cycle initiator v -> ... -> u -> v)
			vEdges := e.pruneGraphOut(rHash, ts-r041Win)
			found2Hop, found2C006 := false, false
			var best2Age int64
			for _, e1 := range vEdges {
				if e1.dst == sHash && e1.minor >= r041Min && e1.ts <= ts {
					found2Hop = true
					age := ts - e1.ts
					if !found2C006 && age <= c006Win && e1.minor >= c006Min && ev.AmountMinor >= c006Min &&
						wave3Similar2(e1.minor, ev.AmountMinor, e.policy.C006AmountTolerancePct) {
						found2C006 = true
						best2Age = age
					} else if !found2C006 {
						best2Age = age
					}
				}
			}
			if found2Hop {
				addRule("R041", "R041_CIRCULAR_FLOW_2HOP", 60)
				dec.GraphSnapshotAgeSeconds = best2Age
				if found2C006 {
					addRule("C006", "C006_TIMED_CIRCULAR_SIMILAR_AMOUNTS_2HOP", 100)
				}
			}

			// 3-hop cycle: v -> w (e1) -> u (e2) -> v (current edge u->v), t1 <= t2 <= ts
			if !found2C006 {
				found3Hop, found3C006 := false, false
				var best3Age int64
				for _, e1 := range vEdges {
					if e1.dst == sHash || e1.dst == rHash || e1.minor < r041Min || e1.ts > ts {
						continue
					}
					wEdges := e.pruneGraphOut(e1.dst, ts-r041Win)
					for _, e2 := range wEdges {
						if e2.dst != sHash || e2.minor < r041Min || e2.ts < e1.ts || e2.ts > ts {
							continue
						}
						found3Hop = true
						age := ts - e1.ts
						if age <= c006Win && e1.minor >= c006Min && e2.minor >= c006Min && ev.AmountMinor >= c006Min &&
							wave3Similar3(e1.minor, e2.minor, ev.AmountMinor, e.policy.C006AmountTolerancePct) {
							found3C006 = true
							best3Age = age
							break
						}
						if !found3C006 {
							best3Age = age
						}
					}
					if found3C006 {
						break
					}
				}
				if found3Hop {
					addRule("R041", "R041_CIRCULAR_FLOW_3HOP", 80)
					if best3Age > dec.GraphSnapshotAgeSeconds {
						dec.GraphSnapshotAgeSeconds = best3Age
					}
					if found3C006 {
						addRule("C006", "C006_TIMED_CIRCULAR_SIMILAR_AMOUNTS_3HOP", 100)
					}
				}
			}
		}

		// Record edge u -> v into rolling graph (capped to last 64 edges per node)
		uOut := append(e.pruneGraphOut(sHash, ts-r041Win), graphEdge{ts: ts, dst: rHash, minor: ev.AmountMinor})
		if len(uOut) > 64 {
			uOut = uOut[len(uOut)-64:]
		}
		e.graphOut[sHash] = uOut

		// R042: Multi-hop rapid layering chain A -> B -> C -> D (>= R042MinHops distinct-node hops)
		r042Min := e.policy.R042MinLak * 100
		if !sAllowed && !rAllowed && ev.AmountMinor >= r042Min {
			hopWin := int64(e.policy.R042MaxHopGapSeconds)
			chainWin := int64(e.policy.R042MaxChainSeconds)
			inStates := e.pruneInChain(sHash, ts-hopWin)
			bestIdx := -1
			for idx, st := range inStates {
				if ts < st.ts || (ts-st.ts) > hopWin || (ts-st.rootTS) > chainWin {
					continue
				}
				if ev.AmountMinor*100 < st.minor*e.policy.R042MinRetentionPct || ev.AmountMinor*100 > st.minor*130 {
					continue
				}
				dupNode := false
				for k := 0; k < st.vLen; k++ {
					if st.visited[k] == rHash {
						dupNode = true
						break
					}
				}
				if dupNode {
					continue
				}
				if bestIdx == -1 || st.hops > inStates[bestIdx].hops {
					bestIdx = idx
				}
			}
			var nextState chainState
			if bestIdx >= 0 {
				prev := inStates[bestIdx]
				nextState = prev
				nextState.ts = ts
				nextState.minor = ev.AmountMinor
				nextState.hops = prev.hops + 1
				if nextState.vLen < len(nextState.visited) {
					nextState.visited[nextState.vLen] = rHash
					nextState.vLen++
				}
				if nextState.hops >= e.policy.R042MinHops {
					age := ts - nextState.rootTS
					if age > dec.GraphSnapshotAgeSeconds {
						dec.GraphSnapshotAgeSeconds = age
					}
					if nextState.hops >= e.policy.R042MinHops+1 || ev.AmountMinor >= e.policy.R042SoloMinLak*100 {
						addRule("R042", "R042_MULTI_HOP_LAYERING_CHAIN", 100)
					} else {
						addRule("R042", "R042_MULTI_HOP_LAYERING_CHAIN", 80)
					}
				}
			} else {
				nextState = chainState{
					ts:     ts,
					rootTS: ts,
					minor:  ev.AmountMinor,
					hops:   1,
					vLen:   2,
				}
				nextState.visited[0] = sHash
				nextState.visited[1] = rHash
			}
			dstStates := append(e.pruneInChain(rHash, ts-hopWin), nextState)
			if len(dstStates) > 16 {
				dstStates = dstStates[len(dstStates)-16:]
			}
			e.inChain[rHash] = dstStates
		}
	}

	if score > 100 {
		score = 100
	}
	dec.Score = score
	if len(matched) > 0 {
		dec.MatchedRules = make([]string, 0, len(matched))
		for id := range matched {
			dec.MatchedRules = append(dec.MatchedRules, id)
		}
		sort.Strings(dec.MatchedRules)
		dec.ReasonCodes = reasons
	}
	if score == 100 {
		dec.AlertEntityHash = sHash
		eligible, suppressed := e.applyCooldown(ts, sHash, matched)
		dec.AlertEligible = eligible
		dec.CooldownSuppressed = suppressed
		if eligible {
			dec.AlertAction = wave1AlertAction
		}
	}
	return dec
}

func (e *Wave3Evaluator) pruneGraphOut(node string, cut int64) []graphEdge {
	q := e.graphOut[node]
	if len(q) == 0 {
		return nil
	}
	i := 0
	for i < len(q) && q[i].ts < cut {
		i++
	}
	if i > 0 {
		q = q[i:]
		if len(q) == 0 {
			delete(e.graphOut, node)
			return nil
		}
		e.graphOut[node] = q
	}
	return q
}

func (e *Wave3Evaluator) pruneInChain(node string, cut int64) []chainState {
	q := e.inChain[node]
	if len(q) == 0 {
		return nil
	}
	i := 0
	for i < len(q) && q[i].ts < cut {
		i++
	}
	if i > 0 {
		q = q[i:]
		if len(q) == 0 {
			delete(e.inChain, node)
			return nil
		}
		e.inChain[node] = q
	}
	return q
}

// EvaluateDailyOffPathGraph runs the off-path directed 2-core dense-group detector (R044)
// on the completed day's high-value non-reversed edges, mathematically eliminating star topologies
// (merchants/payroll) while exposing graphSnapshotAgeSeconds per Plan/FEATURES.md.
func (e *Wave3Evaluator) EvaluateDailyOffPathGraph(snapshotEpoch int64) []Wave3Decision {
	if len(e.dailyEdges) == 0 {
		return nil
	}
	outPeers := map[string]map[string]struct{}{}
	inPeers := map[string]map[string]struct{}{}
	active := map[string]bool{}
	for _, agg := range e.dailyEdges {
		if outPeers[agg.src] == nil {
			outPeers[agg.src] = map[string]struct{}{}
		}
		if inPeers[agg.dst] == nil {
			inPeers[agg.dst] = map[string]struct{}{}
		}
		outPeers[agg.src][agg.dst] = struct{}{}
		inPeers[agg.dst][agg.src] = struct{}{}
		active[agg.src] = true
		active[agg.dst] = true
	}

	// Iteratively peel nodes lacking bidirectional activity or >= 2 distinct neighbors (kills merchant/payroll stars).
	changed := true
	for changed {
		changed = false
		for u := range active {
			outs := outPeers[u]
			ins := inPeers[u]
			if len(outs) < 1 || len(ins) < 1 {
				delete(active, u)
				for v := range outs {
					delete(inPeers[v], u)
				}
				for v := range ins {
					delete(outPeers[v], u)
				}
				delete(outPeers, u)
				delete(inPeers, u)
				changed = true
				continue
			}
			// Count distinct neighbors across both directions
			uniq := len(outs)
			for v := range ins {
				if _, ok := outs[v]; !ok {
					uniq++
				}
			}
			if uniq < 2 {
				delete(active, u)
				for v := range outs {
					delete(inPeers[v], u)
				}
				for v := range ins {
					delete(outPeers[v], u)
				}
				delete(outPeers, u)
				delete(inPeers, u)
				changed = true
			}
		}
	}

	if len(active) < e.policy.R044MinGroupNodes {
		e.dailyEdges = map[string]*dailyEdgeAgg{}
		return nil
	}

	// Find weakly connected components among surviving directed 2-core nodes.
	visited := map[string]bool{}
	nodesSorted := make([]string, 0, len(active))
	for u := range active {
		nodesSorted = append(nodesSorted, u)
	}
	sort.Strings(nodesSorted)

	var results []Wave3Decision
	minVol := e.policy.R044MinGroupLak * 100
	for _, start := range nodesSorted {
		if visited[start] {
			continue
		}
		comp := []string{start}
		visited[start] = true
		for head := 0; head < len(comp); head++ {
			u := comp[head]
			for v := range outPeers[u] {
				if active[v] && !visited[v] {
					visited[v] = true
					comp = append(comp, v)
				}
			}
			for v := range inPeers[u] {
				if active[v] && !visited[v] {
					visited[v] = true
					comp = append(comp, v)
				}
			}
		}
		if len(comp) < e.policy.R044MinGroupNodes {
			continue
		}
		inComp := make(map[string]bool, len(comp))
		for _, u := range comp {
			inComp[u] = true
		}
		dirEdges := 0
		var totalVol int64
		var latestTS int64
		nodeVol := make(map[string]int64, len(comp))
		for _, u := range comp {
			for v := range outPeers[u] {
				if !inComp[v] {
					continue
				}
				if agg := e.dailyEdges[u+"|"+v]; agg != nil {
					dirEdges++
					totalVol += agg.volume
					nodeVol[u] += agg.volume
					nodeVol[v] += agg.volume
					if agg.lastTS > latestTS {
						latestTS = agg.lastTS
					}
				}
			}
		}
		if dirEdges < e.policy.R044MinGroupEdges || totalVol < minVol {
			continue
		}
		// Pick deterministic primary entity (highest internal group volume, tie-break lex hash).
		primary := comp[0]
		for _, u := range comp[1:] {
			if nodeVol[u] > nodeVol[primary] || (nodeVol[u] == nodeVol[primary] && u < primary) {
				primary = u
			}
		}
		age := snapshotEpoch - latestTS
		if age < 0 {
			age = 0
		}
		matched := map[string]bool{"R044": true}
		eligible, suppressed := e.applyCooldown(snapshotEpoch, primary, matched)
		dec := Wave3Decision{
			Wave1Decision: Wave1Decision{
				Score:              100,
				AlertEligible:      eligible,
				AlertAction:        wave1NoAlertAction,
				CooldownSuppressed: suppressed,
				MatchedRules:       []string{"R044"},
				ReasonCodes:        []string{"R044_UNUSUAL_DENSE_TRANSFER_GROUP"},
				AlertEntityHash:    primary,
				BlockingEnabled:    false,
				ProductionReady:    false,
			},
			GraphSnapshotAgeSeconds: age,
		}
		if eligible {
			dec.AlertAction = wave1AlertAction
		}
		results = append(results, dec)
	}
	e.dailyEdges = map[string]*dailyEdgeAgg{}
	return results
}

func (e *Wave3Evaluator) Prune(cutoffEpoch int64) {
	cutInq := cutoffEpoch - 300
	cutR047 := cutoffEpoch - int64(e.policy.R047WindowSeconds)
	cutR041 := cutoffEpoch - int64(e.policy.R041WindowSeconds)
	cutR042 := cutoffEpoch - int64(e.policy.R042MaxHopGapSeconds)
	cutCD := cutoffEpoch - int64(e.policy.EpisodeCooldownSeconds)

	for k, q := range e.sInq5m {
		if len(q) == 0 || q[len(q)-1] < cutInq {
			delete(e.sInq5m, k)
		}
	}
	for k, q := range e.sInqAll5m {
		if len(q) == 0 || q[len(q)-1].ts < cutInq {
			delete(e.sInqAll5m, k)
			delete(e.sInqAllCnt, k)
		}
	}
	for k, q := range e.sInqP2P5m {
		if len(q) == 0 || q[len(q)-1].ts < cutInq {
			delete(e.sInqP2P5m, k)
			delete(e.sInqP2PCnt, k)
		}
	}
	for k, q := range e.sInqErr5m {
		if len(q) == 0 || q[len(q)-1] < cutInq {
			delete(e.sInqErr5m, k)
		}
	}
	for k, q := range e.bankOutage60s {
		if len(q) == 0 || q[len(q)-1].ts < cutoffEpoch-60 {
			delete(e.bankOutage60s, k)
			delete(e.bankOutageCnt, k)
		}
	}
	for k, rec := range e.inqByRef {
		if rec.ts < cutR047 {
			delete(e.inqByRef, k)
		}
	}
	for k, tc := range e.pairInqCcy {
		if tc.ts < cutR047 {
			delete(e.pairInqCcy, k)
		}
	}
	for k, q := range e.sInqForR047 {
		if len(q) == 0 || q[len(q)-1].ts < cutR047 {
			delete(e.sInqForR047, k)
			delete(e.sInqForR047Cnt, k)
		}
	}
	for k, q := range e.graphOut {
		if len(q) == 0 || q[len(q)-1].ts < cutR041 {
			delete(e.graphOut, k)
		}
	}
	for k, q := range e.inChain {
		if len(q) == 0 || q[len(q)-1].ts < cutR042 {
			delete(e.inChain, k)
		}
	}
	for k, ts := range e.lastAlertEpoch {
		if ts < cutCD {
			delete(e.lastAlertEpoch, k)
		}
	}
}
