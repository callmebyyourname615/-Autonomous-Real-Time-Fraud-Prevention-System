package observations

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	CoreBaselineContract        = "lmps-core-baseline-v1"
	CoreFeedbackContract        = "lmps-core-feedback-v1"
	CoreTrainingContract        = "lmps-core-training-v1"
	CoreHistoricalFeatureMethod = "WAVE2_POINT_IN_TIME_V1"

	maxBaselineAccounts = 250000
	maxBaselinePeers    = 128
	maxLastSeenAgeSec   = 60 * 86400
)

// All 27 LAPNet member banks (including exact case variants seen in LMPS observations).
var allLapnetMembers = []string{
	"BCEL", "APB", "LDB", "LVB", "JDB", "STB", "BIC", "ICBC", "BOC", "VTB",
	"IDB", "ACLEDA", "MJB", "MJBL", "SACOM", "KBANK", "BFL", "PSVB", "MB", "PB",
	"LCNB", "LMM", "SFT", "UMONEY.MB", "Umoney.MB", "LBB", "VCBLAO", "LOCA.JDB", "FINA.LBB",
}

// Wave2BaselineSnapshot stores a Zero-PII persistent behavioral baseline (SHA-256 hashed entities only).
type Wave2BaselineSnapshot struct {
	Contract         string                   `json:"contract"`
	TrainedAtUtc     string                   `json:"trainedAtUtc"`
	Source           string                   `json:"source"`
	TrainedTransfers int64                    `json:"trainedTransfers"`
	DaysCovered      int                      `json:"daysCovered"`
	SenderMedians    map[string]int64         `json:"senderMedians"`
	SenderKnownPairs map[string][]string      `json:"senderKnownPairs"`
	SenderHourlyRate map[string]int           `json:"senderHourlyRate"`
	SenderCcys       map[string][]string      `json:"senderCcys"`
	RecvMedians      map[string]int64         `json:"recvMedians"`
	RecvSenders      map[string][]string      `json:"recvSenders"`
	ReceiveOnly      []string                 `json:"receiveOnly"`
	LastSeenEpoch    map[string]int64         `json:"lastSeenEpoch"`
	FingerprintV2    *BehavioralFingerprintV2 `json:"fingerprintV2,omitempty"`
}

// CoreTrainingSummary stores compact Zero-PII telemetry for /api/portal/v1/health.
type CoreTrainingSummary struct {
	FeatureMethod           string `json:"featureMethod,omitempty"`
	SkippedLateTransfers    int64  `json:"skippedLateTransfers,omitempty"`
	SkippedInvalidTransfers int64  `json:"skippedInvalidTransfers,omitempty"`
	Contract                string `json:"contract"`
	TrainedAtUtc            string `json:"trainedAtUtc"`
	Source                  string `json:"source"`
	BaselineReady           bool   `json:"baselineReady"`
	AllMembersEnabled       bool   `json:"allMembersEnabled"`
	MemberCount             int    `json:"memberCount"`
	TrainedTransfers        int64  `json:"trainedTransfers"`
	DaysCovered             int    `json:"daysCovered"`
	ProfiledSenders         int    `json:"profiledSenders"`
	ProfiledReceivers       int    `json:"profiledReceivers"`
	KnownPairsCount         int    `json:"knownPairsCount"`
	ReceiveOnlyCount        int    `json:"receiveOnlyCount"`
	TrackedLastSeen         int    `json:"trackedLastSeen"`
	FingerprintV2Ready      bool   `json:"fingerprintV2Ready"`
	SenderP95Count          int    `json:"senderP95Count"`
	SenderHourClockCount    int    `json:"senderHourClockCount"`
	SenderCorridorsCount    int    `json:"senderCorridorsCount"`
	MerchantCandidates      int    `json:"merchantCandidates"`
	FeatureSnapshots        int64  `json:"featureSnapshots"`
	FeedbackLoaded          bool   `json:"feedbackLoaded"`
	FeedbackWatchlist       int    `json:"feedbackWatchlist"`
	FeedbackRestricted      int    `json:"feedbackRestricted"`
	FeedbackAllowlist       int    `json:"feedbackAllowlist"`
}

// CoreFeedbackSnapshot is written atomically by the Web Portal BFF and hot-reloaded by shadow-worker.
// Contains strictly Zero-PII 12-char entity hash prefixes or full 64-char SHA-256 hex hashes.
type CoreFeedbackSnapshot struct {
	Contract             string         `json:"contract"`
	UpdatedAtUtc         string         `json:"updatedAtUtc"`
	WatchlistTokens      []string       `json:"watchlistTokens"`
	RestrictedTokens     []string       `json:"restrictedTokens"`
	AllowlistTokens      []string       `json:"allowlistTokens"`
	ConfirmedFraudTokens []string       `json:"confirmedFraudTokens,omitempty"`
	ConfirmedLegitTokens []string       `json:"confirmedLegitTokens,omitempty"`
	ApprovedMerchants    []string       `json:"approvedMerchants,omitempty"`
	FalsePositiveCount   map[string]int `json:"falsePositiveCount,omitempty"`
}

// CoreFeedbackState holds compiled O(1) lookup tables for dynamic feedback enforcement in shadow-worker.
type CoreFeedbackState struct {
	Loaded          bool
	UpdatedAtUtc    string
	watchlist       map[string]bool
	restricted      map[string]bool
	allowlist       map[string]bool
	confirmedFraud  map[string]bool
	confirmedLegit  map[string]bool
	watchlistCount  int
	restrictedCount int
	allowlistCount  int
}

// onlineLearner incrementally updates frozen baselines AFTER each evaluated transaction (zero self-leakage).
type onlineLearner struct {
	daysSeen      map[string]bool
	senderRes     map[string]*baselineReservoir
	senderTxCount map[string]int
	senderCcys    map[string]map[string]struct{}
	senderHasOut  map[string]bool
	recvRes       map[string]*baselineReservoir
	trainedCount  int64
}

func newOnlineLearner(seedDays int, seedTransfers int64) *onlineLearner {
	return &onlineLearner{
		daysSeen:      map[string]bool{},
		senderRes:     map[string]*baselineReservoir{},
		senderTxCount: map[string]int{},
		senderCcys:    map[string]map[string]struct{}{},
		senderHasOut:  map[string]bool{},
		recvRes:       map[string]*baselineReservoir{},
		trainedCount:  seedTransfers,
	}
}

// EnableAllMembers expands Wave 1+2 evaluation scope from BCEL-only to all 27 LAPNet member banks.
func (e *Wave2Evaluator) EnableAllMembers(extra []string) int {
	for _, m := range allLapnetMembers {
		if m != "" {
			e.w1.memberSet[m] = true
		}
	}
	for _, m := range extra {
		if trimmed := strings.TrimSpace(m); trimmed != "" {
			e.w1.memberSet[trimmed] = true
		}
	}
	return len(e.w1.memberSet)
}

// EnableAllMembers expands Wave 3 graph/inquiry evaluation scope to all 27 LAPNet member banks.
func (e *Wave3Evaluator) EnableAllMembers(extra []string) int {
	for _, m := range allLapnetMembers {
		if m != "" {
			e.memberSet[m] = true
		}
	}
	for _, m := range extra {
		if trimmed := strings.TrimSpace(m); trimmed != "" {
			e.memberSet[trimmed] = true
		}
	}
	return len(e.memberSet)
}

// EnableOnlineLearning activates frozen-baseline mode with empty or pre-loaded maps so live traffic
// progressively profiles accounts without requiring a multi-week warm-up wait.
func (e *Wave2Evaluator) EnableOnlineLearning(seedTransfers int64) *onlineLearner {
	if !e.w1.baselineFrozen {
		e.FreezeBaseline()
	}
	if e.w1.frozenMedians == nil {
		e.w1.frozenMedians = map[string]int64{}
	}
	if e.w1.frozenKnownPairs == nil {
		e.w1.frozenKnownPairs = map[string]map[string]struct{}{}
	}
	if e.frozenSenderHourlyRate == nil {
		e.frozenSenderHourlyRate = map[string]int{}
	}
	if e.frozenSenderCcys == nil {
		e.frozenSenderCcys = map[string]map[string]struct{}{}
	}
	if e.frozenRecvMedians == nil {
		e.frozenRecvMedians = map[string]int64{}
	}
	if e.frozenRecvSenders == nil {
		e.frozenRecvSenders = map[string]map[string]struct{}{}
	}
	if e.frozenReceiveOnly == nil {
		e.frozenReceiveOnly = map[string]bool{}
	}
	if e.lastSeenEpoch == nil {
		e.lastSeenEpoch = map[string]int64{}
	}
	if e.fpV2 == nil {
		e.fpV2 = newBehavioralFingerprintV2()
	}
	return newOnlineLearner(e.draftDaysCount, seedTransfers)
}

func reservoirMedian(vals []int64) int64 {
	if len(vals) == 0 {
		return 0
	}
	cp := make([]int64, len(vals))
	copy(cp, vals)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	return cp[len(cp)/2]
}

// LearnOnlineEvent updates the behavioral baseline AFTER Evaluate() so an event never leaks into its own check.
func (e *Wave2Evaluator) LearnOnlineEvent(ol *onlineLearner, ev Wave1Event) {
	if ol == nil || !e.w1.baselineFrozen {
		return
	}
	if !e.w1.memberSet[ev.FromMember] && !e.w1.memberSet[ev.ToMember] {
		return
	}
	ol.trainedCount++
	txLao := ev.TxTime.In(wave1LaoZone)
	dayStr := txLao.Format("2006-01-02")
	if !ol.daysSeen[dayStr] {
		ol.daysSeen[dayStr] = true
		if e.draftDaysCount < len(ol.daysSeen) {
			e.draftDaysCount = len(ol.daysSeen)
		}
	}
	days := e.draftDaysCount
	if days < 1 {
		days = 1
	}

	ccy := strings.ToUpper(strings.TrimSpace(ev.Currency))
	isSuccess := ev.Result == "OK" && !ev.ShouldRevert

	var sHash, rHash string
	if ev.FromMember != "" && ev.FromAccount != "" {
		sHash = EntityHash(ev.FromMember, ev.FromAccount)
	}
	if ev.ToMember != "" && ev.ToAccount != "" {
		rHash = EntityHash(ev.ToMember, ev.ToAccount)
	}

	if sHash != "" {
		ol.senderHasOut[sHash] = true
		delete(e.frozenReceiveOnly, sHash)

		if len(ol.senderTxCount) < maxBaselineAccounts || ol.senderTxCount[sHash] > 0 {
			ol.senderTxCount[sHash]++
			cnt := ol.senderTxCount[sHash]
			if cnt >= 5 {
				perDay := cnt / days
				if perDay < 1 {
					perDay = 1
				}
				if prev, ok := e.frozenSenderHourlyRate[sHash]; !ok || perDay > prev {
					e.frozenSenderHourlyRate[sHash] = perDay
				}
			}
		}

		if ccy == "LAK" && ev.AmountMinor > 0 {
			b := ol.senderRes[sHash]
			if b == nil && len(ol.senderRes) < maxBaselineAccounts {
				b = &baselineReservoir{vals: make([]int64, 0, 8)}
				ol.senderRes[sHash] = b
			}
			if b != nil {
				b.seen++
				if len(b.vals) < wave1BaselineCap {
					b.vals = append(b.vals, ev.AmountMinor)
				} else {
					b.vals[b.seen%wave1BaselineCap] = ev.AmountMinor
				}
				if b.seen >= e.policy.Wave1.C002MinBaselineTx {
					if med := reservoirMedian(b.vals); med > 0 {
						e.w1.frozenMedians[sHash] = med
					}
				}
			}
		}

		if ccy != "" {
			if len(ol.senderCcys) < maxBaselineAccounts || ol.senderCcys[sHash] != nil {
				cm := ol.senderCcys[sHash]
				if cm == nil {
					cm = map[string]struct{}{}
					ol.senderCcys[sHash] = cm
				}
				cm[ccy] = struct{}{}
				if ol.senderTxCount[sHash] >= e.policy.R032MinDraftTx {
					fcm := e.frozenSenderCcys[sHash]
					if fcm == nil {
						fcm = map[string]struct{}{}
						e.frozenSenderCcys[sHash] = fcm
					}
					fcm[ccy] = struct{}{}
				}
			}
		}

		if rHash != "" {
			if len(e.w1.frozenKnownPairs) < maxBaselineAccounts || e.w1.frozenKnownPairs[sHash] != nil {
				peers := e.w1.frozenKnownPairs[sHash]
				if peers == nil {
					peers = map[string]struct{}{}
					e.w1.frozenKnownPairs[sHash] = peers
				}
				if len(peers) < maxBaselinePeers {
					peers[rHash] = struct{}{}
				}
			}
		}
	}

	if rHash != "" && isSuccess {
		if ccy == "LAK" && ev.AmountMinor > 0 {
			b := ol.recvRes[rHash]
			if b == nil && len(ol.recvRes) < maxBaselineAccounts {
				b = &baselineReservoir{vals: make([]int64, 0, 8)}
				ol.recvRes[rHash] = b
			}
			if b != nil {
				b.seen++
				if len(b.vals) < wave1BaselineCap {
					b.vals = append(b.vals, ev.AmountMinor)
				} else {
					b.vals[b.seen%wave1BaselineCap] = ev.AmountMinor
				}
				if b.seen >= e.policy.Wave1.C002MinBaselineTx {
					if med := reservoirMedian(b.vals); med > 0 {
						e.frozenRecvMedians[rHash] = med
					}
				}
				if b.seen >= e.policy.R034MinDraftInflows && !ol.senderHasOut[rHash] {
					if _, hadOut := e.w1.frozenMedians[rHash]; !hadOut {
						e.frozenReceiveOnly[rHash] = true
					}
				}
			}
		}
		if sHash != "" {
			if len(e.frozenRecvSenders) < maxBaselineAccounts || e.frozenRecvSenders[rHash] != nil {
				sm := e.frozenRecvSenders[rHash]
				if sm == nil {
					sm = map[string]struct{}{}
					e.frozenRecvSenders[rHash] = sm
				}
				if len(sm) < maxBaselinePeers {
					sm[sHash] = struct{}{}
				}
			}
		}
	}

	if e.fpV2 != nil {
		var sVals []int64
		if sHash != "" && ol.senderRes[sHash] != nil {
			sVals = ol.senderRes[sHash].vals
		}
		e.fpV2.RecordEvent(ev, sHash, rHash, sVals)
	}
}

// ExportBaselineSnapshot produces a compact, Zero-PII snapshot of the evaluator's learned baseline.
func (e *Wave2Evaluator) ExportBaselineSnapshot(source string, trainedTransfers int64) *Wave2BaselineSnapshot {
	snap := &Wave2BaselineSnapshot{
		Contract:         CoreBaselineContract,
		TrainedAtUtc:     time.Now().UTC().Format(time.RFC3339),
		Source:           source,
		TrainedTransfers: trainedTransfers,
		DaysCovered:      e.draftDaysCount,
		SenderMedians:    make(map[string]int64, len(e.w1.frozenMedians)),
		SenderKnownPairs: make(map[string][]string, len(e.w1.frozenKnownPairs)),
		SenderHourlyRate: make(map[string]int, len(e.frozenSenderHourlyRate)),
		SenderCcys:       make(map[string][]string, len(e.frozenSenderCcys)),
		RecvMedians:      make(map[string]int64, len(e.frozenRecvMedians)),
		RecvSenders:      make(map[string][]string, len(e.frozenRecvSenders)),
		ReceiveOnly:      make([]string, 0, len(e.frozenReceiveOnly)),
		LastSeenEpoch:    make(map[string]int64, len(e.lastSeenEpoch)),
		FingerprintV2:    e.fpV2.ExportCopy(),
	}
	for k, v := range e.w1.frozenMedians {
		if len(snap.SenderMedians) >= maxBaselineAccounts {
			break
		}
		snap.SenderMedians[k] = v
	}
	for k, peers := range e.w1.frozenKnownPairs {
		if len(snap.SenderKnownPairs) >= maxBaselineAccounts {
			break
		}
		if len(peers) == 0 {
			continue
		}
		list := make([]string, 0, len(peers))
		for p := range peers {
			if len(list) >= maxBaselinePeers {
				break
			}
			list = append(list, p)
		}
		sort.Strings(list)
		snap.SenderKnownPairs[k] = list
	}
	for k, v := range e.frozenSenderHourlyRate {
		if len(snap.SenderHourlyRate) >= maxBaselineAccounts {
			break
		}
		snap.SenderHourlyRate[k] = v
	}
	for k, cm := range e.frozenSenderCcys {
		if len(snap.SenderCcys) >= maxBaselineAccounts {
			break
		}
		list := make([]string, 0, len(cm))
		for c := range cm {
			list = append(list, c)
		}
		sort.Strings(list)
		snap.SenderCcys[k] = list
	}
	for k, v := range e.frozenRecvMedians {
		if len(snap.RecvMedians) >= maxBaselineAccounts {
			break
		}
		snap.RecvMedians[k] = v
	}
	for k, sm := range e.frozenRecvSenders {
		if len(snap.RecvSenders) >= maxBaselineAccounts {
			break
		}
		if len(sm) == 0 {
			continue
		}
		list := make([]string, 0, len(sm))
		for s := range sm {
			if len(list) >= maxBaselinePeers {
				break
			}
			list = append(list, s)
		}
		sort.Strings(list)
		snap.RecvSenders[k] = list
	}
	for k, ok := range e.frozenReceiveOnly {
		if ok {
			snap.ReceiveOnly = append(snap.ReceiveOnly, k)
		}
	}
	sort.Strings(snap.ReceiveOnly)

	cutoff := time.Now().Unix() - maxLastSeenAgeSec
	for k, ts := range e.lastSeenEpoch {
		if ts < cutoff {
			continue
		}
		if len(snap.LastSeenEpoch) >= maxBaselineAccounts {
			break
		}
		snap.LastSeenEpoch[k] = ts
	}
	return snap
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// SaveBaselineSnapshot writes the gzip-compressed Zero-PII baseline atomically (mode 0600).
func (e *Wave2Evaluator) SaveBaselineSnapshot(path, source string, trainedTransfers int64) (*Wave2BaselineSnapshot, error) {
	snap := e.ExportBaselineSnapshot(source, trainedTransfers)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	gz := gzip.NewWriter(f)
	encErr := json.NewEncoder(gz).Encode(snap)
	closeGzErr := gz.Close()
	closeFErr := f.Close()
	if encErr != nil || closeGzErr != nil || closeFErr != nil {
		_ = os.Remove(tmp)
		if encErr != nil {
			return nil, encErr
		}
		if closeGzErr != nil {
			return nil, closeGzErr
		}
		return nil, closeFErr
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return nil, err
	}
	return snap, nil
}

// LoadBaselineSnapshot loads a previously trained Zero-PII baseline snapshot into Wave2Evaluator.
func (e *Wave2Evaluator) LoadBaselineSnapshot(path string) (*Wave2BaselineSnapshot, error) {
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

	var snap Wave2BaselineSnapshot
	if err := json.NewDecoder(gz).Decode(&snap); err != nil {
		return nil, err
	}
	if snap.Contract != CoreBaselineContract {
		return nil, failure("CORE_BASELINE_CONTRACT_INVALID")
	}

	e.w1.frozenMedians = make(map[string]int64, len(snap.SenderMedians))
	for k, v := range snap.SenderMedians {
		e.w1.frozenMedians[k] = v
	}
	e.w1.frozenKnownPairs = make(map[string]map[string]struct{}, len(snap.SenderKnownPairs))
	for k, list := range snap.SenderKnownPairs {
		m := make(map[string]struct{}, len(list))
		for _, p := range list {
			m[p] = struct{}{}
		}
		e.w1.frozenKnownPairs[k] = m
	}
	e.w1.draftSamples = nil
	e.w1.draftPairs = nil
	e.w1.baselineFrozen = true

	e.draftDaysCount = snap.DaysCovered
	if e.draftDaysCount < 1 {
		e.draftDaysCount = 1
	}
	e.frozenSenderHourlyRate = make(map[string]int, len(snap.SenderHourlyRate))
	for k, v := range snap.SenderHourlyRate {
		e.frozenSenderHourlyRate[k] = v
	}
	e.frozenSenderCcys = make(map[string]map[string]struct{}, len(snap.SenderCcys))
	for k, list := range snap.SenderCcys {
		m := make(map[string]struct{}, len(list))
		for _, c := range list {
			m[c] = struct{}{}
		}
		e.frozenSenderCcys[k] = m
	}
	e.frozenRecvMedians = make(map[string]int64, len(snap.RecvMedians))
	for k, v := range snap.RecvMedians {
		e.frozenRecvMedians[k] = v
	}
	e.frozenRecvSenders = make(map[string]map[string]struct{}, len(snap.RecvSenders))
	for k, list := range snap.RecvSenders {
		m := make(map[string]struct{}, len(list))
		for _, s := range list {
			m[s] = struct{}{}
		}
		e.frozenRecvSenders[k] = m
	}
	e.frozenReceiveOnly = make(map[string]bool, len(snap.ReceiveOnly))
	for _, k := range snap.ReceiveOnly {
		e.frozenReceiveOnly[k] = true
	}
	e.lastSeenEpoch = make(map[string]int64, len(snap.LastSeenEpoch))
	for k, ts := range snap.LastSeenEpoch {
		e.lastSeenEpoch[k] = ts
	}
	if snap.FingerprintV2 != nil {
		snap.FingerprintV2.ensureRuntimeMaps()
		e.fpV2 = snap.FingerprintV2
	} else {
		e.fpV2 = newBehavioralFingerprintV2()
	}
	e.draftSenderTxCount = nil
	e.draftSenderCcys = nil
	e.draftRecvInflows = nil
	e.draftRecvSenders = nil
	e.draftHasOutflow = nil
	return &snap, nil
}

// BuildTrainingSummary constructs compact Zero-PII telemetry for /api/portal/v1/health.
func (e *Wave2Evaluator) BuildTrainingSummary(source string, trainedTransfers int64, allMembers bool, fb *CoreFeedbackState) CoreTrainingSummary {
	knownPairs := 0
	for _, m := range e.w1.frozenKnownPairs {
		knownPairs += len(m)
	}
	sum := CoreTrainingSummary{
		Contract:          CoreTrainingContract,
		TrainedAtUtc:      time.Now().UTC().Format(time.RFC3339),
		Source:            source,
		BaselineReady:     e.w1.baselineFrozen,
		AllMembersEnabled: allMembers,
		MemberCount:       len(e.w1.memberSet),
		TrainedTransfers:  trainedTransfers,
		DaysCovered:       e.draftDaysCount,
		ProfiledSenders:   len(e.w1.frozenMedians),
		ProfiledReceivers: len(e.frozenRecvMedians),
		KnownPairsCount:   knownPairs,
		ReceiveOnlyCount:  len(e.frozenReceiveOnly),
		TrackedLastSeen:   len(e.lastSeenEpoch),
	}
	if e.fpV2 != nil {
		e.fpV2.ensureRuntimeMaps()
		sum.FingerprintV2Ready = len(e.fpV2.SenderHourMask) > 0
		sum.SenderP95Count = len(e.fpV2.SenderP95)
		sum.SenderHourClockCount = len(e.fpV2.SenderHourMask)
		sum.SenderCorridorsCount = len(e.fpV2.corridorSet)
	}
	if fb != nil && fb.Loaded {
		sum.FeedbackLoaded = true
		sum.FeedbackWatchlist = fb.watchlistCount
		sum.FeedbackRestricted = fb.restrictedCount
		sum.FeedbackAllowlist = fb.allowlistCount
	}
	return sum
}

func saveTrainingSummary(path string, sum CoreTrainingSummary) error {
	if path == "" {
		return nil
	}
	raw, err := json.MarshalIndent(sum, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, raw, 0o600)
}

func normalizeHexToken(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if len(s) != 12 && len(s) != 64 {
		return ""
	}
	for _, ch := range s {
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) {
			return ""
		}
	}
	return s
}

// LoadCoreFeedback parses /home/admin/lmps_portal_state/core-feedback.json into fast lookup maps.
func LoadCoreFeedback(path string) (*CoreFeedbackState, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var snap CoreFeedbackSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, err
	}
	if snap.Contract != CoreFeedbackContract {
		return nil, failure("CORE_FEEDBACK_CONTRACT_INVALID")
	}
	st := &CoreFeedbackState{
		Loaded:         true,
		UpdatedAtUtc:   snap.UpdatedAtUtc,
		watchlist:      map[string]bool{},
		restricted:     map[string]bool{},
		allowlist:      map[string]bool{},
		confirmedFraud: map[string]bool{},
		confirmedLegit: map[string]bool{},
	}
	for _, t := range snap.WatchlistTokens {
		if norm := normalizeHexToken(t); norm != "" {
			st.watchlist[norm] = true
		}
	}
	for _, t := range snap.RestrictedTokens {
		if norm := normalizeHexToken(t); norm != "" {
			st.restricted[norm] = true
		}
	}
	for _, t := range snap.ConfirmedFraudTokens {
		if norm := normalizeHexToken(t); norm != "" {
			st.confirmedFraud[norm] = true
			st.watchlist[norm] = true
		}
	}
	for _, t := range snap.ConfirmedLegitTokens {
		if norm := normalizeHexToken(t); norm != "" {
			st.confirmedLegit[norm] = true
			if !st.restricted[norm] && !st.confirmedFraud[norm] {
				st.allowlist[norm] = true
			}
		}
	}
	for _, t := range snap.ApprovedMerchants {
		if norm := normalizeHexToken(t); norm != "" {
			st.confirmedLegit[norm] = true
			if !st.restricted[norm] && !st.confirmedFraud[norm] {
				st.allowlist[norm] = true
			}
		}
	}
	for _, t := range snap.AllowlistTokens {
		if norm := normalizeHexToken(t); norm != "" {
			if !st.restricted[norm] && !st.confirmedFraud[norm] {
				st.allowlist[norm] = true
			}
		}
	}
	st.watchlistCount = len(st.watchlist)
	st.restrictedCount = len(st.restricted)
	st.allowlistCount = len(st.allowlist)
	return st, nil
}

func matchesToken(fullHash string, set map[string]bool) bool {
	if len(set) == 0 || len(fullHash) < 12 {
		return false
	}
	return set[fullHash] || set[fullHash[:12]]
}

// ApplyCoreFeedback overlays Portal Watchlist (R010/C003), Restriction (R001/R009), and False-Positive
// allowlist learning onto a Wave 1+2 decision while keeping ALERT_ONLY and 15m cooldown discipline.
func (e *Wave2Evaluator) ApplyCoreFeedback(fb *CoreFeedbackState, ev Wave1Event, dec Wave1Decision) Wave1Decision {
	if fb == nil || !fb.Loaded {
		return dec
	}
	var sHash, rHash string
	if ev.FromMember != "" && ev.FromAccount != "" {
		sHash = EntityHash(ev.FromMember, ev.FromAccount)
	}
	if ev.ToMember != "" && ev.ToAccount != "" {
		rHash = EntityHash(ev.ToMember, ev.ToAccount)
	}

	sRestricted := matchesToken(sHash, fb.restricted)
	rRestricted := matchesToken(rHash, fb.restricted)
	sWatch := matchesToken(sHash, fb.watchlist)
	rWatch := matchesToken(rHash, fb.watchlist)
	sAllow := !sRestricted && !sWatch && matchesToken(sHash, fb.allowlist)
	rAllow := !rRestricted && !rWatch && matchesToken(rHash, fb.allowlist)

	// Suppress repeated noisy velocity/fan-out alerts on analyst-confirmed false-positive entities.
	if dec.AlertEligible && !sRestricted && !rRestricted && !sWatch && !rWatch {
		isCriticalCompliance := false
		for _, id := range dec.MatchedRules {
			if id == "R017" || id == "R047" || id == "R001" || id == "R009" {
				isCriticalCompliance = true
				break
			}
		}
		if !isCriticalCompliance {
			if (dec.AlertEntityHash != "" && matchesToken(dec.AlertEntityHash, fb.allowlist)) ||
				(sAllow && dec.AlertEntityHash == sHash) || (rAllow && dec.AlertEntityHash == rHash) {
				if dec.AlertEntityHash != "" {
					delete(e.lastAlertEpoch, dec.AlertEntityHash)
				}
				dec.AlertEligible = false
				dec.AlertAction = wave1NoAlertAction
				dec.CooldownSuppressed = true
				dec.SuppressionReason = "GOVERNED_ALLOWLIST"
				dec.ReasonCodes = append(dec.ReasonCodes, "GOVERNED_ALLOWLIST_SUPPRESSION")
				return dec
			}
		}
	}

	if !sRestricted && !rRestricted && !sWatch && !rWatch {
		return dec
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

	if rRestricted {
		addRule("R001", "R001_DESTINATION_RESTRICTED_LIST", 100)
	}
	if sRestricted {
		addRule("R009", "R009_SOURCE_RESTRICTED_LIST", 100)
	}
	if sWatch || rWatch {
		addRule("R010", "R010_WATCHLIST_ENTITY_MATCH", 50)
		if matchedSet["R038"] {
			addRule("C003", "C003_SMALL_TEST_LARGE_WATCHLIST", 100)
		}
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

	// A new restriction can escalate an earlier velocity episode; repeated restrictions still cool down.
	criticalRestriction := sRestricted || rRestricted
	if score == 100 && (criticalRestriction || (!dec.AlertEligible && !dec.CooldownSuppressed)) {
		dec.AlertEligible = false
		dec.CooldownSuppressed = false
		dec.AlertAction = wave1NoAlertAction
		dec.SuppressionReason = ""
		alertEntity := sHash
		if rRestricted && !sRestricted {
			alertEntity = rHash
		} else if rWatch && !sWatch && alertEntity == "" {
			alertEntity = rHash
		}
		if alertEntity == "" {
			alertEntity = rHash
		}
		dec.AlertEntityHash = alertEntity
		ts := ev.TxTime.In(wave1LaoZone).Unix()
		if alertEntity != "" {
			cdKey := "FB|" + strings.TrimPrefix(shadowCooldownKey(alertEntity, dec.MatchedRules), "W2|")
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

// trainShadowBaseline performs a strictly READ ONLY historical scan over the last N days of
// fraud_ingest.observations in PostgreSQL (Zero-PII, zero schema writes) and writes a frozen
// Wave2BaselineSnapshot + CoreTrainingSummary that shadow-worker hot-reloads automatically.
func trainShadowBaseline(ctx context.Context, pool *pgxpool.Pool, c *Configuration) (CoreTrainingSummary, error) {
	var summary CoreTrainingSummary

	days := 21
	if raw := strings.TrimSpace(os.Getenv("LMPS_SHADOW_TRAIN_DAYS")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 1 && n <= 60 {
			days = n
		}
	}
	baselinePath := strings.TrimSpace(os.Getenv("LMPS_SHADOW_BASELINE_FILE"))
	if baselinePath == "" {
		baselinePath = "/home/admin/lmps_portal_state/shadow-baseline-v1.json.gz"
	}
	summaryPath := strings.TrimSpace(os.Getenv("LMPS_SHADOW_SUMMARY_FILE"))
	if summaryPath == "" {
		summaryPath = "/home/admin/lmps_portal_state/core-training-summary.json"
	}
	allMembers := strings.ToLower(strings.TrimSpace(os.Getenv("LMPS_SHADOW_ALL_MEMBERS"))) != "false"
	excludedMembers := parseExcludedMembers()

	// Load locked Wave 2 policy from PostgreSQL binding (fallback to env file if provided).
	var w2Bytes []byte
	if err := pool.QueryRow(ctx, `SELECT p.wave2_document::text
 FROM fraud_processing.shadow_rule_bindings b
 JOIN fraud_processing.shadow_rule_policies p ON p.id=b.policy_id
 WHERE b.consumer=$1 AND b.configuration=$2`, c.Consumer, c.id).Scan(&w2Bytes); err != nil {
		w2Path := strings.TrimSpace(os.Getenv("LMPS_SHADOW_WAVE2_POLICY_FILE"))
		if w2Path == "" {
			return summary, failure("CORE_TRAIN_POLICY_UNAVAILABLE")
		}
		var rerr error
		w2Bytes, rerr = os.ReadFile(w2Path)
		if rerr != nil {
			return summary, failure("CORE_TRAIN_POLICY_FILE_UNAVAILABLE")
		}
	}
	w2Pol, _, err := ParseWave2Policy(w2Bytes)
	if err != nil {
		return summary, err
	}
	evalW2 := NewWave2Evaluator(w2Pol)
	evalW2.fpV2 = newBehavioralFingerprintV2()
	if allMembers {
		evalW2.EnableAllMembers(c.Members)
	}

	merchantsPath := strings.TrimSpace(os.Getenv("LMPS_SHADOW_MERCHANTS_FILE"))
	if merchantsPath == "" {
		merchantsPath = "/home/admin/lmps_portal_state/merchant-candidates.json"
	}
	featureDir := strings.TrimSpace(os.Getenv("LMPS_SHADOW_FEATURES_DIR"))
	if featureDir == "" {
		featureDir = "/home/admin/lmps_portal_state/features"
	}
	if os.MkdirAll(featureDir, 0o700) != nil {
		return summary, failure("CORE_TRAIN_FEATURE_DIRECTORY_FAILED")
	}
	stagingDir, err := os.MkdirTemp(featureDir, ".historical-")
	if err != nil {
		return summary, failure("CORE_TRAIN_FEATURE_DIRECTORY_FAILED")
	}
	defer os.RemoveAll(stagingDir)
	featWriter := NewFeatureSnapshotWriter(stagingDir)
	learner := evalW2.EnableOnlineLearning(0)
	var lastFeatureTime, lastPruneTime time.Time
	var skippedLate, skippedInvalid int64
	var featureSnapsCount int64 = 0
	var featBuf []FeatureSnapshotRecord

	sinceTs := time.Now().UTC().Add(-time.Duration(days) * 24 * time.Hour)
	cursorTs := sinceTs
	var cursorID int64 = 0
	var trained int64 = 0

	const pageSize = 25000
	const pageSQL = `SELECT
  o.observed_at,o.event_id,o.source_id,
  to_char(o.source_txtime,'YYYY-MM-DD HH24:MI:SS.US'),
  i.from_member,i.to_member,
  COALESCE(o.sender::text,''),
  COALESCE(o.receiver::text,''),
  COALESCE(o.amount::text,''),
  COALESCE(o.currency,''),
  COALESCE(o.source_result,''),
  COALESCE(i.source_qr_type,''),
  (COALESCE(o.reversal_code,0)=1)
 FROM fraud_ingest.observations o
 JOIN fraud_ingest.identity_observations i ON i.observed_at=o.observed_at AND i.event_id=o.event_id
 WHERE o.configuration=$1
  AND o.observed_at >= $2
  AND (o.observed_at,o.event_id) > ($3,$4)
 ORDER BY o.observed_at ASC,o.event_id ASC
 LIMIT $5`

	for ctx.Err() == nil {
		pageCtx, cancel := context.WithTimeout(ctx, 180*time.Second)
		tx, err := pool.BeginTx(pageCtx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
		if err != nil {
			cancel()
			return summary, failure("CORE_TRAIN_DB_UNAVAILABLE")
		}
		_, _ = tx.Exec(pageCtx, "SET LOCAL statement_timeout='170s'")
		rows, err := tx.Query(pageCtx, pageSQL, c.id, sinceTs, cursorTs, cursorID, pageSize)
		if err != nil {
			_ = tx.Rollback(context.Background())
			cancel()
			return summary, failure("CORE_TRAIN_QUERY_FAILED")
		}

		count := 0
		for rows.Next() {
			var r shadowObsRow
			if scanErr := rows.Scan(
				&r.ObservedAt, &r.EventID, &r.SourceID,
				&r.SourceTxtime,
				&r.FromMember, &r.ToMember, &r.SenderKey, &r.ReceiverKey,
				&r.AmountText, &r.Currency, &r.SourceResult,
				&r.SourceQRType, &r.ShouldRevert,
			); scanErr != nil {
				rows.Close()
				_ = tx.Rollback(context.Background())
				cancel()
				return summary, failure("CORE_TRAIN_SCAN_FAILED")
			}
			cursorTs = r.ObservedAt
			cursorID = r.EventID
			count++

			if excludedMembers[strings.ToUpper(strings.TrimSpace(r.FromMember))] ||
				excludedMembers[strings.ToUpper(strings.TrimSpace(r.ToMember))] ||
				strings.EqualFold(strings.TrimSpace(r.FromMember), strings.TrimSpace(r.ToMember)) {
				continue
			}
			txTime, ok := parseLaoWallTime(r.SourceTxtime)
			amtMinor, amountOK := ParseExactMinor(r.AmountText)
			if !ok || !amountOK {
				skippedInvalid++
				continue
			}
			if !lastFeatureTime.IsZero() && txTime.Before(lastFeatureTime) {
				skippedLate++
				continue
			}
			if lastPruneTime.IsZero() || txTime.Sub(lastPruneTime) >= time.Hour {
				evalW2.Prune(txTime.Unix() - 3600)
				lastPruneTime = txTime
			}
			lastFeatureTime = txTime
			w1Ev := Wave1Event{
				SourceID:     strconv.FormatInt(r.SourceID, 10),
				TxTime:       txTime,
				FromMember:   r.FromMember,
				FromAccount:  r.SenderKey,
				ToMember:     r.ToMember,
				ToAccount:    r.ReceiverKey,
				AmountMinor:  amtMinor,
				Currency:     r.Currency,
				Result:       r.SourceResult,
				QRType:       r.SourceQRType,
				ShouldRevert: r.ShouldRevert,
			}
			decision := evalW2.Evaluate(Wave2Event{Wave1Event: w1Ev}, false)
			_, behav := evalW2.EvaluateBehavioralV2(evalW2.fpV2, w1Ev, decision, r.SourceID, r.SourceTxtime)
			evalW2.LearnOnlineEvent(learner, w1Ev)
			trained++
			if r.SourceID%100 == 0 {
				behav.Snapshot.PopulationSample = true
				behav.Snapshot.FeatureMethod = CoreHistoricalFeatureMethod
				behav.Snapshot.SampleReason = "HISTORICAL_1PCT"
				featBuf = append(featBuf, behav.Snapshot)
				if len(featBuf) >= 1000 {
					if featWriter.AppendBatch("features-historical.jsonl", featBuf) != nil {
						rows.Close()
						_ = tx.Rollback(context.Background())
						cancel()
						return summary, failure("CORE_TRAIN_FEATURE_WRITE_FAILED")
					}
					featureSnapsCount += int64(len(featBuf))
					featBuf = featBuf[:0]
				}
			}
		}
		rowsErr := rows.Err()
		rows.Close()
		_ = tx.Rollback(context.Background())
		cancel()
		if rowsErr != nil {
			return summary, failure("CORE_TRAIN_READ_FAILED")
		}
		if count < pageSize {
			break
		}
		if trained%250000 < pageSize {
			log.Printf("core training progress: trained_transfers=%d days_seen=%d skipped_late=%d skipped_invalid=%d", trained, evalW2.draftDaysCount, skippedLate, skippedInvalid)
		}
	}

	if ctx.Err() != nil {
		return summary, failure("CORE_TRAIN_CANCELLED")
	}
	if len(featBuf) > 0 {
		if featWriter.AppendBatch("features-historical.jsonl", featBuf) != nil {
			return summary, failure("CORE_TRAIN_FEATURE_WRITE_FAILED")
		}
		featureSnapsCount += int64(len(featBuf))
	}
	if trained == 0 || featureSnapsCount == 0 {
		return summary, failure("CORE_TRAIN_INSUFFICIENT_HISTORY")
	}
	if os.Rename(filepath.Join(stagingDir, "features-historical.jsonl"),
		filepath.Join(featureDir, "features-historical.jsonl")) != nil {
		return summary, failure("CORE_TRAIN_FEATURE_PUBLISH_FAILED")
	}

	evalW2.FreezeBaseline()
	if _, err := evalW2.SaveBaselineSnapshot(baselinePath, "HISTORICAL_PG_21D", trained); err != nil {
		return summary, failure("CORE_TRAIN_SAVE_FAILED")
	}

	merchRep := evalW2.DiscoverMerchantCandidates(evalW2.fpV2)
	_ = saveMerchantCandidates(merchantsPath, merchRep)

	var fb *CoreFeedbackState
	if fbPath := strings.TrimSpace(os.Getenv("LMPS_SHADOW_FEEDBACK_FILE")); fbPath != "" {
		fb, _ = LoadCoreFeedback(fbPath)
	}
	summary = evalW2.BuildTrainingSummary("HISTORICAL_PG_21D", trained, allMembers, fb)
	summary.MerchantCandidates = merchRep.Count
	summary.FeatureSnapshots = featureSnapsCount
	summary.FeatureMethod = CoreHistoricalFeatureMethod
	summary.SkippedLateTransfers = skippedLate
	summary.SkippedInvalidTransfers = skippedInvalid
	if saveTrainingSummary(summaryPath, summary) != nil {
		return summary, failure("CORE_TRAIN_SUMMARY_WRITE_FAILED")
	}
	return summary, nil
}

// RecordDraftSampleOnly updates draft baseline accumulators directly (fast path for 5M+ row historical training
// without running sliding-window alert evaluations).
func (e *Wave2Evaluator) RecordDraftSampleOnly(ev Wave1Event) {
	if e.w1.baselineFrozen {
		return
	}
	if !e.w1.memberSet[ev.FromMember] && !e.w1.memberSet[ev.ToMember] {
		return
	}
	txLao := ev.TxTime.In(wave1LaoZone)
	ts := txLao.Unix()
	dayStr := txLao.Format("2006-01-02")
	ccy := strings.ToUpper(strings.TrimSpace(ev.Currency))
	isSuccess := ev.Result == "OK" && !ev.ShouldRevert

	var sHash, rHash string
	if ev.FromMember != "" && ev.FromAccount != "" {
		sHash = EntityHash(ev.FromMember, ev.FromAccount)
	}
	if ev.ToMember != "" && ev.ToAccount != "" {
		rHash = EntityHash(ev.ToMember, ev.ToAccount)
	}

	if !e.draftDaySeen[dayStr] {
		e.draftDaySeen[dayStr] = true
		e.draftDaysCount++
	}
	if sHash != "" {
		e.lastSeenEpoch[sHash] = ts
		e.draftSenderTxCount[sHash]++
		e.draftHasOutflow[sHash] = true
		if ccy == "LAK" && ev.AmountMinor > 0 {
			b := e.w1.draftSamples[sHash]
			if b == nil && len(e.w1.draftSamples) < maxBaselineAccounts {
				b = &baselineReservoir{vals: make([]int64, 0, 8)}
				e.w1.draftSamples[sHash] = b
			}
			if b != nil {
				b.seen++
				if len(b.vals) < wave1BaselineCap {
					b.vals = append(b.vals, ev.AmountMinor)
				} else {
					b.vals[b.seen%wave1BaselineCap] = ev.AmountMinor
				}
			}
		}
		if ccy != "" {
			if len(e.draftSenderCcys) < maxBaselineAccounts || e.draftSenderCcys[sHash] != nil {
				cm := e.draftSenderCcys[sHash]
				if cm == nil {
					cm = map[string]struct{}{}
					e.draftSenderCcys[sHash] = cm
				}
				cm[ccy] = struct{}{}
			}
		}
		if rHash != "" {
			if len(e.w1.draftPairs) < maxBaselineAccounts || e.w1.draftPairs[sHash] != nil {
				peers := e.w1.draftPairs[sHash]
				if peers == nil {
					peers = map[string]struct{}{}
					e.w1.draftPairs[sHash] = peers
				}
				if len(peers) < maxBaselinePeers {
					peers[rHash] = struct{}{}
				}
			}
		}
	}
	if rHash != "" {
		e.lastSeenEpoch[rHash] = ts
		if isSuccess {
			if ccy == "LAK" && ev.AmountMinor > 0 {
				b := e.draftRecvInflows[rHash]
				if b == nil && len(e.draftRecvInflows) < maxBaselineAccounts {
					b = &baselineReservoir{vals: make([]int64, 0, 8)}
					e.draftRecvInflows[rHash] = b
				}
				if b != nil {
					b.seen++
					if len(b.vals) < wave1BaselineCap {
						b.vals = append(b.vals, ev.AmountMinor)
					} else {
						b.vals[b.seen%wave1BaselineCap] = ev.AmountMinor
					}
				}
			}
			if sHash != "" {
				if len(e.draftRecvSenders) < maxBaselineAccounts || e.draftRecvSenders[rHash] != nil {
					sm := e.draftRecvSenders[rHash]
					if sm == nil {
						sm = map[string]struct{}{}
						e.draftRecvSenders[rHash] = sm
					}
					if len(sm) < maxBaselinePeers {
						sm[sHash] = struct{}{}
					}
				}
			}
		}
	}

	if e.fpV2 != nil {
		var sVals []int64
		if sHash != "" && e.w1.draftSamples[sHash] != nil {
			sVals = e.w1.draftSamples[sHash].vals
		}
		e.fpV2.RecordEvent(ev, sHash, rHash, sVals)
	}
}

func parseExcludedMembers() map[string]bool {
	excluded := map[string]bool{"EASYTAX": true}
	if rawExcl := strings.TrimSpace(os.Getenv("LMPS_SHADOW_EXCLUDED_MEMBERS")); rawExcl != "" {
		excluded = map[string]bool{}
		for _, tok := range strings.Split(rawExcl, ",") {
			if m := strings.ToUpper(strings.TrimSpace(tok)); m != "" {
				excluded[m] = true
			}
		}
	}
	return excluded
}
