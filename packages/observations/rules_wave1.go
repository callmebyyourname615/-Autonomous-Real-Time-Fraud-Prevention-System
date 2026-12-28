package observations

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	Wave1RulesContract  = "lmps-wave1-rules-v1"
	Wave1PolicyContract = "lmps-wave1-policy-v1"
	wave1AlertAction    = "HIGH_RISK_ALERT_ONLY"
	wave1NoAlertAction  = "NO_ALERT"
	wave1BaselineCap    = 31
)

var wave1LaoZone = time.FixedZone("UTC+7", 7*3600)

// Real BCEL account/limit/compliance failure codes; deliberately excludes TEMPORARY_DOWN and ITMX infra outages.
var wave1AbuseResults = map[string]bool{
	"EXCEED_LITMIT":            true,
	"ACCOUNT_BLOCKED_BY_LAW":   true,
	"ACCOUNT_CLOSED":           true,
	"ACCOUNT_CLASS_NOT_ALLOW":  true,
	"ACCOUNT_STATUS_NOT_ALLOW": true,
	"MAXIMUM_BALANCE_REACHED":  true,
	"0013: The total balance of receiver account is over limit. Max allowed balance.": true,
	"QR_WAS_PAID_ALREADY": true,
	"DECLINE":             true,
	"Invalid merchant":    true,
}

// Wave1Policy holds explicit, reviewed candidate thresholds for the 11 Wave 1 rules.
// Never hardcode raw customer/hub account IDs; optional allowlists store SHA-256 hex of "member|account".
type Wave1Policy struct {
	SchemaVersion             string   `json:"schemaVersion"`
	Version                   string   `json:"version"`
	EvidenceRef               string   `json:"evidenceRef"`
	Purpose                   string   `json:"purpose"`
	Members                   []string `json:"members"`
	EpisodeCooldownSeconds    int      `json:"episodeCooldownSeconds"`
	R002MinTx60s              int      `json:"r002MinTx60s"`
	R002SoloAlertMinTx60s     int      `json:"r002SoloAlertMinTx60s"`
	R014MinTx300s             int      `json:"r014MinTx300s"`
	R017AbuseFailMin300s      int      `json:"r017AbuseFailMin300s"`
	R017SoloAlertMin300s      int      `json:"r017SoloAlertMin300s"`
	R017LawBlockedAlert       bool     `json:"r017LawBlockedAlert"`
	R029NightStartHour        int      `json:"r029NightStartHour"`
	R029NightEndHourExclusive int      `json:"r029NightEndHourExclusive"`
	R029MinLak                int64    `json:"r029MinLak"`
	R029HighLak               int64    `json:"r029HighLak"`
	R029MinThb                int64    `json:"r029MinThb"`
	R029MinUsd                int64    `json:"r029MinUsd"`
	R019MinLak300s            int64    `json:"r019MinLak300s"`
	R015P2PMinReceivers300s   int      `json:"r015P2pMinReceivers300s"`
	R015AllMinReceivers300s   int      `json:"r015AllMinReceivers300s"`
	R004P2PMinSenders3600s    int      `json:"r004P2pMinSenders3600s"`
	C002MinLak                int64    `json:"c002MinLak"`
	C002MinMedianRatio        int64    `json:"c002MinMedianRatio"`
	C002MinBaselineTx         int      `json:"c002MinBaselineTx"`
	AllowlistedSenderHashes   []string `json:"allowlistedSenderHashes"`
	AllowlistedReceiverHashes []string `json:"allowlistedReceiverHashes"`
}

func ParseWave1Policy(data []byte) (*Wave1Policy, string, error) {
	if len(data) == 0 || len(data) > 262144 {
		return nil, "", failure("WAVE1_POLICY_SIZE_INVALID")
	}
	var p Wave1Policy
	if err := decodeClosed(data, &p, true); err != nil {
		return nil, "", failure("WAVE1_POLICY_INVALID")
	}
	if p.SchemaVersion != Wave1PolicyContract || !namePattern.MatchString(p.Version) ||
		strings.TrimSpace(p.EvidenceRef) == "" || len(p.EvidenceRef) > 256 ||
		(p.Purpose != "CANDIDATE_REVIEW_ONLY" && p.Purpose != "SYNTHETIC_TEST_ONLY") ||
		len(p.Members) < 1 || len(p.Members) > 100 ||
		p.EpisodeCooldownSeconds < 60 || p.EpisodeCooldownSeconds > 86400 ||
		p.R002MinTx60s < 2 || p.R002SoloAlertMinTx60s < p.R002MinTx60s ||
		p.R014MinTx300s < p.R002MinTx60s ||
		p.R017AbuseFailMin300s < 1 || p.R017SoloAlertMin300s < p.R017AbuseFailMin300s ||
		p.R029NightStartHour < 0 || p.R029NightStartHour > 23 ||
		p.R029NightEndHourExclusive < 1 || p.R029NightEndHourExclusive > 24 ||
		p.R029MinLak <= 0 || p.R029HighLak < p.R029MinLak ||
		p.R029MinThb <= 0 || p.R029MinUsd <= 0 ||
		p.R019MinLak300s <= 0 ||
		p.R015P2PMinReceivers300s < 2 || p.R015AllMinReceivers300s < p.R015P2PMinReceivers300s ||
		p.R004P2PMinSenders3600s < 2 ||
		p.C002MinLak <= 0 || p.C002MinMedianRatio < 2 || p.C002MinBaselineTx < 1 {
		return nil, "", failure("WAVE1_POLICY_INVALID")
	}
	for _, h := range append(append([]string{}, p.AllowlistedSenderHashes...), p.AllowlistedReceiverHashes...) {
		if !validWitness(h) {
			return nil, "", failure("WAVE1_POLICY_ALLOWLIST_HASH_INVALID")
		}
	}
	sum := sha256.Sum256(data)
	return &p, hex.EncodeToString(sum[:]), nil
}

// Wave1Event represents a single transfer event at UTC+7 txtime for chronological evaluation.
// AmountMinor stores exact decimal*100 (satang/cents) to avoid floating-point drift.
type Wave1Event struct {
	SourceID     string
	TxTime       time.Time
	RequestTime  string
	FromMember   string
	FromAccount  string
	ToMember     string
	ToAccount    string
	AmountMinor  int64
	Currency     string
	Result       string
	QRType       string
	ShouldRevert bool
}

// ParseExactMinor parses a decimal string (e.g. "100000000.00") into exact *100 minor units.
func ParseExactMinor(raw string) (int64, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || s == `\N` || strings.HasPrefix(s, "-") {
		return 0, false
	}
	parts := strings.Split(s, ".")
	if len(parts) > 2 {
		return 0, false
	}
	whole, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || whole < 0 || whole > math.MaxInt64/100-1 {
		return 0, false
	}
	var frac int64
	if len(parts) == 2 {
		f := parts[1]
		if len(f) == 1 {
			f += "0"
		} else if len(f) > 2 {
			f = f[:2]
		}
		frac, err = strconv.ParseInt(f, 10, 64)
		if err != nil || frac < 0 {
			return 0, false
		}
	}
	return whole*100 + frac, true
}

func EntityHash(member, account string) string {
	sum := sha256.Sum256([]byte(member + "|" + account))
	return hex.EncodeToString(sum[:])
}

type Wave1Decision struct {
	SuppressionReason  string   `json:"suppressionReason,omitempty"`
	Score              int      `json:"score"`
	AlertEligible      bool     `json:"alertEligible"`
	AlertAction        string   `json:"alertAction"`
	CooldownSuppressed bool     `json:"cooldownSuppressed"`
	MatchedRules       []string `json:"matchedRules"`
	ReasonCodes        []string `json:"reasonCodes"`
	AlertEntityHash    string   `json:"alertEntityHash,omitempty"`
	BlockingEnabled    bool     `json:"blockingEnabled"`
	ProductionReady    bool     `json:"productionReady"`
}

type timedAmt struct {
	ts    int64
	minor int64
}

type timedKey struct {
	ts  int64
	key string
}

type baselineReservoir struct {
	seen int
	vals []int64
}

// Wave1Evaluator evaluates the 11 Wave 1 rules chronologically with exact sliding windows,
// 15-minute episode cooldown, optional hashed hub allowlists, and frozen 21-day ATO baselines.
type Wave1Evaluator struct {
	policy           *Wave1Policy
	memberSet        map[string]bool
	allowSenders     map[string]bool
	allowReceivers   map[string]bool
	baselineFrozen   bool
	draftSamples     map[string]*baselineReservoir
	draftPairs       map[string]map[string]struct{}
	frozenMedians    map[string]int64
	frozenKnownPairs map[string]map[string]struct{}

	s60            map[string][]int64
	s300           map[string][]int64
	sAbuse300      map[string][]int64
	sAmt300        map[string][]timedAmt
	sAmtSum        map[string]int64
	sFanoutAll300  map[string][]timedKey
	sFanoutAllCnt  map[string]map[string]int
	sFanoutP2P300  map[string][]timedKey
	sFanoutP2PCnt  map[string]map[string]int
	rFaninP2P3600  map[string][]timedKey
	rFaninP2PCnt   map[string]map[string]int
	lastAlertEpoch map[string]int64
}

func NewWave1Evaluator(policy *Wave1Policy) *Wave1Evaluator {
	e := &Wave1Evaluator{
		policy:         policy,
		memberSet:      make(map[string]bool, len(policy.Members)),
		allowSenders:   make(map[string]bool, len(policy.AllowlistedSenderHashes)),
		allowReceivers: make(map[string]bool, len(policy.AllowlistedReceiverHashes)),
		draftSamples:   make(map[string]*baselineReservoir),
		draftPairs:     make(map[string]map[string]struct{}),
		s60:            make(map[string][]int64),
		s300:           make(map[string][]int64),
		sAbuse300:      make(map[string][]int64),
		sAmt300:        make(map[string][]timedAmt),
		sAmtSum:        make(map[string]int64),
		sFanoutAll300:  make(map[string][]timedKey),
		sFanoutAllCnt:  make(map[string]map[string]int),
		sFanoutP2P300:  make(map[string][]timedKey),
		sFanoutP2PCnt:  make(map[string]map[string]int),
		rFaninP2P3600:  make(map[string][]timedKey),
		rFaninP2PCnt:   make(map[string]map[string]int),
		lastAlertEpoch: make(map[string]int64),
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

// FreezeBaseline locks the collected draft-period sender medians and known sender->receiver pairs
// so holdout/live C002 evaluation never leaks future observations.
func (e *Wave1Evaluator) FreezeBaseline() (sendersWithBaseline int) {
	if e.baselineFrozen {
		return len(e.frozenMedians)
	}
	e.frozenMedians = make(map[string]int64, len(e.draftSamples)/2)
	for sh, b := range e.draftSamples {
		if b.seen >= e.policy.C002MinBaselineTx && len(b.vals) > 0 {
			sort.Slice(b.vals, func(i, j int) bool { return b.vals[i] < b.vals[j] })
			med := b.vals[len(b.vals)/2]
			if med > 0 {
				e.frozenMedians[sh] = med
			}
		}
	}
	e.frozenKnownPairs = e.draftPairs
	e.draftSamples = nil
	e.draftPairs = nil
	e.baselineFrozen = true
	return len(e.frozenMedians)
}

func (e *Wave1Evaluator) Prune(cutoffEpoch int64) {
	for k, q := range e.s60 {
		if len(q) == 0 || q[len(q)-1] < cutoffEpoch {
			delete(e.s60, k)
		}
	}
	for k, q := range e.s300 {
		if len(q) == 0 || q[len(q)-1] < cutoffEpoch {
			delete(e.s300, k)
		}
	}
	for k, q := range e.sAbuse300 {
		if len(q) == 0 || q[len(q)-1] < cutoffEpoch {
			delete(e.sAbuse300, k)
		}
	}
	for k, q := range e.sAmt300 {
		if len(q) == 0 || q[len(q)-1].ts < cutoffEpoch {
			delete(e.sAmt300, k)
			delete(e.sAmtSum, k)
		}
	}
	for k, q := range e.sFanoutAll300 {
		if len(q) == 0 || q[len(q)-1].ts < cutoffEpoch {
			delete(e.sFanoutAll300, k)
			delete(e.sFanoutAllCnt, k)
		}
	}
	for k, q := range e.sFanoutP2P300 {
		if len(q) == 0 || q[len(q)-1].ts < cutoffEpoch {
			delete(e.sFanoutP2P300, k)
			delete(e.sFanoutP2PCnt, k)
		}
	}
	for k, q := range e.rFaninP2P3600 {
		if len(q) == 0 || q[len(q)-1].ts < cutoffEpoch {
			delete(e.rFaninP2P3600, k)
			delete(e.rFaninP2PCnt, k)
		}
	}
	cdCutoff := cutoffEpoch - int64(e.policy.EpisodeCooldownSeconds)
	for k, ts := range e.lastAlertEpoch {
		if ts < cdCutoff {
			delete(e.lastAlertEpoch, k)
		}
	}
}

func appendWindowInt(q []int64, ts, winSec int64) []int64 {
	q = append(q, ts)
	cut := ts - winSec
	i := 0
	for i < len(q) && q[i] < cut {
		i++
	}
	if i > 0 {
		q = q[i:]
	}
	return q
}

func appendWindowKey(q []timedKey, cnt map[string]int, ts int64, key string, winSec int64) ([]timedKey, map[string]int) {
	if cnt == nil {
		cnt = make(map[string]int)
	}
	q = append(q, timedKey{ts: ts, key: key})
	cnt[key]++
	cut := ts - winSec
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
	}
	return q, cnt
}

// Evaluate processes one chronological transfer event and returns a deterministic ALERT_ONLY decision.
func (e *Wave1Evaluator) Evaluate(ev Wave1Event, recordDraftBaseline bool) Wave1Decision {
	dec := Wave1Decision{AlertAction: wave1NoAlertAction, BlockingEnabled: false, ProductionReady: false}
	if !e.memberSet[ev.FromMember] && !e.memberSet[ev.ToMember] {
		return dec
	}
	txLao := ev.TxTime.In(wave1LaoZone)
	ts := txLao.Unix()
	hour := txLao.Hour()
	ccy := strings.ToUpper(strings.TrimSpace(ev.Currency))
	isP2P := ev.QRType == "" || ev.QRType == `\N`

	var sHash, rHash string
	if ev.FromMember != "" && ev.FromAccount != "" {
		sHash = EntityHash(ev.FromMember, ev.FromAccount)
	}
	if ev.ToMember != "" && ev.ToAccount != "" {
		rHash = EntityHash(ev.ToMember, ev.ToAccount)
	}
	sAllowed := sHash != "" && e.allowSenders[sHash]
	rAllowed := rHash != "" && e.allowReceivers[rHash]

	// Record draft baseline samples (only while baseline is unfrozen and in draft period).
	if recordDraftBaseline && !e.baselineFrozen && sHash != "" {
		if ccy == "LAK" && ev.AmountMinor > 0 {
			b := e.draftSamples[sHash]
			if b == nil {
				b = &baselineReservoir{vals: make([]int64, 0, 8)}
				e.draftSamples[sHash] = b
			}
			b.seen++
			if len(b.vals) < wave1BaselineCap {
				b.vals = append(b.vals, ev.AmountMinor)
			} else {
				// Deterministic stride replacement (keeps evaluator 100% reproducible without PRNG state).
				b.vals[b.seen%wave1BaselineCap] = ev.AmountMinor
			}
		}
		if rHash != "" {
			peers := e.draftPairs[sHash]
			if peers == nil {
				peers = make(map[string]struct{})
				e.draftPairs[sHash] = peers
			}
			// Bound stored peers per hub sender so payroll accounts never bloat memory.
			if len(peers) < 256 {
				peers[rHash] = struct{}{}
			}
		}
	}

	score := 0
	matchedSet := map[string]bool{}
	reasons := make([]string, 0, 6)
	addRule := func(id, reason string, pts int) {
		matchedSet[id] = true
		if reason != "" {
			reasons = append(reasons, reason)
		}
		score += pts
	}

	var matchedR002, matchedR014, matchedR015, matchedR019, matchedR029, matchedR004 bool

	if sHash != "" {
		// R002 (60s) & R014 (300s) sender velocity
		q60 := appendWindowInt(e.s60[sHash], ts, 60)
		e.s60[sHash] = q60
		q300 := appendWindowInt(e.s300[sHash], ts, 300)
		e.s300[sHash] = q300

		if !sAllowed {
			if len(q60) >= e.policy.R002SoloAlertMinTx60s {
				matchedR002 = true
				addRule("R002", "R002_EXTREME_60S_VELOCITY", 100)
			} else if len(q60) >= e.policy.R002MinTx60s {
				matchedR002 = true
				addRule("R002", "R002_HIGH_60S_VELOCITY", 50)
			}
			if len(q300) >= e.policy.R014MinTx300s {
				matchedR014 = true
				addRule("R014", "R014_HIGH_300S_VELOCITY", 50)
			}
		}

		// R017: Security/account-abuse failures only (excludes TEMPORARY_DOWN / ITMX infra errors)
		if e.policy.R017LawBlockedAlert && ev.Result == "ACCOUNT_BLOCKED_BY_LAW" {
			addRule("R017", "R017_ACCOUNT_BLOCKED_BY_LAW", 100)
		} else if wave1AbuseResults[ev.Result] {
			qa := appendWindowInt(e.sAbuse300[sHash], ts, 300)
			e.sAbuse300[sHash] = qa
			if len(qa) >= e.policy.R017SoloAlertMin300s {
				addRule("R017", "R017_SEVERE_ABUSE_FAIL_BURST", 100)
			} else if len(qa) >= e.policy.R017AbuseFailMin300s {
				addRule("R017", "R017_ABUSE_FAIL_BURST", 60)
			}
		}

		// R019: Cumulative 5m LAK amount per sender
		if ccy == "LAK" && ev.AmountMinor > 0 {
			qa := append(e.sAmt300[sHash], timedAmt{ts: ts, minor: ev.AmountMinor})
			sum := e.sAmtSum[sHash] + ev.AmountMinor
			cut := ts - 300
			i := 0
			for i < len(qa) && qa[i].ts < cut {
				sum -= qa[i].minor
				i++
			}
			if i > 0 {
				qa = qa[i:]
			}
			e.sAmt300[sHash] = qa
			e.sAmtSum[sHash] = sum
			if !sAllowed && sum >= e.policy.R019MinLak300s*100 {
				matchedR019 = true
				addRule("R019", "R019_RAPID_5M_CUMULATIVE_LAK", 50)
			}
		}

		// R015: Distinct recipients in 5m (P2P qrtype=NULL prioritized vs all)
		if rHash != "" {
			qAll, cAll := appendWindowKey(e.sFanoutAll300[sHash], e.sFanoutAllCnt[sHash], ts, rHash, 300)
			e.sFanoutAll300[sHash], e.sFanoutAllCnt[sHash] = qAll, cAll
			var p2pCount int
			if isP2P {
				qP, cP := appendWindowKey(e.sFanoutP2P300[sHash], e.sFanoutP2PCnt[sHash], ts, rHash, 300)
				e.sFanoutP2P300[sHash], e.sFanoutP2PCnt[sHash] = qP, cP
				p2pCount = len(cP)
			}
			if !sAllowed {
				if isP2P && p2pCount >= e.policy.R015P2PMinReceivers300s {
					matchedR015 = true
					addRule("R015", "R015_P2P_DISTINCT_RECEIVERS_5M", 60)
				} else if len(cAll) >= e.policy.R015AllMinReceivers300s {
					matchedR015 = true
					addRule("R015", "R015_ALL_DISTINCT_RECEIVERS_5M", 60)
				}
			}
		}

		// R029: Off-hours (00:00-05:00 UTC+7) high-value multi-currency transfer
		inNight := (e.policy.R029NightStartHour < e.policy.R029NightEndHourExclusive &&
			hour >= e.policy.R029NightStartHour && hour < e.policy.R029NightEndHourExclusive) ||
			(e.policy.R029NightStartHour > e.policy.R029NightEndHourExclusive &&
				(hour >= e.policy.R029NightStartHour || hour < e.policy.R029NightEndHourExclusive))
		if inNight && ev.AmountMinor > 0 {
			switch ccy {
			case "LAK":
				if ev.AmountMinor >= e.policy.R029HighLak*100 {
					matchedR029 = true
					addRule("R029", "R029_NIGHT_VERY_HIGH_LAK", 80)
				} else if ev.AmountMinor >= e.policy.R029MinLak*100 {
					matchedR029 = true
					addRule("R029", "R029_NIGHT_HIGH_LAK", 60)
				}
			case "THB":
				if ev.AmountMinor >= e.policy.R029MinThb*100 {
					matchedR029 = true
					addRule("R029", "R029_NIGHT_HIGH_THB", 60)
				}
			case "USD":
				if ev.AmountMinor >= e.policy.R029MinUsd*100 {
					matchedR029 = true
					addRule("R029", "R029_NIGHT_HIGH_USD", 60)
				}
			}
		}

		// C002 = R003 (new recipient) + R005 (unusual amount vs frozen 21d median) + R029 (unusual night time)
		if e.baselineFrozen && matchedR029 && ccy == "LAK" && ev.AmountMinor >= e.policy.C002MinLak*100 && rHash != "" {
			if med, ok := e.frozenMedians[sHash]; ok && ev.AmountMinor >= med*e.policy.C002MinMedianRatio {
				peers := e.frozenKnownPairs[sHash]
				if _, seen := peers[rHash]; !seen {
					addRule("R003", "R003_LARGE_NEW_RECIPIENT", 20)
					addRule("R005", "R005_UNUSUAL_AMOUNT_VS_BASELINE", 20)
					addRule("C002", "C002_NIGHT_ATO_NEW_RECIPIENT", 100)
				}
			}
		}

		// C005 = R015 (P2P/all fan-out) + (R019 cumulative amount OR R002 velocity)
		if matchedR015 && (matchedR019 || matchedR002) {
			addRule("C005", "C005_MULE_SPRAY_BURST", 100)
		}
		_ = matchedR014
	}

	// R004: Distinct P2P senders paying one receiver in 60m (collection mule)
	if isP2P && rHash != "" && sHash != "" {
		qIn, cIn := appendWindowKey(e.rFaninP2P3600[rHash], e.rFaninP2PCnt[rHash], ts, sHash, 3600)
		e.rFaninP2P3600[rHash], e.rFaninP2PCnt[rHash] = qIn, cIn
		if !rAllowed && len(cIn) >= e.policy.R004P2PMinSenders3600s {
			matchedR004 = true
			addRule("R004", "R004_P2P_DISTINCT_SENDERS_60M", 80)
		}
	}

	if score > 100 {
		score = 100
	}
	dec.Score = score
	if len(matchedSet) > 0 {
		dec.MatchedRules = make([]string, 0, len(matchedSet))
		for id := range matchedSet {
			dec.MatchedRules = append(dec.MatchedRules, id)
		}
		sort.Strings(dec.MatchedRules)
		dec.ReasonCodes = reasons
	}

	// Episode cooldown applies strictly to Score==100 alerts per primary entity (receiver if R004-driven, else sender).
	if score == 100 {
		alertEntity := sHash
		if alertEntity == "" || (matchedR004 && !matchedR002 && !matchedR015 && !matchedR019) {
			alertEntity = rHash
		}
		dec.AlertEntityHash = alertEntity
		if alertEntity != "" {
			if prev, ok := e.lastAlertEpoch[alertEntity]; ok && (ts-prev) < int64(e.policy.EpisodeCooldownSeconds) {
				dec.CooldownSuppressed = true
				return dec
			}
			e.lastAlertEpoch[alertEntity] = ts
		}
		dec.AlertEligible = true
		dec.AlertAction = wave1AlertAction
	}
	return dec
}
