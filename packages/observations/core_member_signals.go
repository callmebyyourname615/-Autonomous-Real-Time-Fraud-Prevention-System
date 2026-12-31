package observations

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"
)

const CoreSignalIngestContract = "lmps-member-signal-v1"

// MemberSignalRecord is a strictly Zero-PII NDJSON event ingested via POST /api/portal/v1/ingest/signals.
// Supports both Phase 1.1 live INQUIRY events (R016, R046, R047, R048) and Phase 6.2 MEMBER_SIGNAL
// intelligence feeds (R011, R012, R013, R031, R035, R049, R050, C008).
type MemberSignalRecord struct {
	Contract      string `json:"contract"`
	Kind          string `json:"kind"` // "MEMBER_SIGNAL" | "INQUIRY"
	ObservedAtUtc string `json:"observedAtUtc"`
	SourceBank    string `json:"sourceBank"`
	EntityToken   string `json:"entityToken,omitempty"` // 12-char or 64-char hex entity hash (Zero-PII)
	SignalType    string `json:"signalType,omitempty"`  // NEW_DEVICE | AUTH_CHANGE | FRAUD_REPORT | OPEN_CASE | PRIOR_SUSPENSION | CROSS_BORDER_FIRST | NEAR_TIER_LIMIT
	// Optional Inquiry fields (when Kind == "INQUIRY", accounts are hashed/opaque keys only)
	FromMember      string `json:"fromMember,omitempty"`
	FromAccountKey  string `json:"fromAccountKey,omitempty"`
	ToMember        string `json:"toMember,omitempty"`
	ToAccountKey    string `json:"toAccountKey,omitempty"`
	Result          string `json:"result,omitempty"`
	QRType          string `json:"qrType,omitempty"`
	Reference       string `json:"reference,omitempty"`
	AccountCurrency string `json:"accountCurrency,omitempty"`
}

type activeBankSignal struct {
	signalType string
	sourceBank string
	expiresAt  int64
}

// MemberSignalStore tails member-signals.jsonl incrementally and caches active Zero-PII bank signals.
type MemberSignalStore struct {
	readable  bool
	fileInfo  os.FileInfo
	path      string
	offset    int64
	byToken   map[string][]activeBankSignal
	lastPrune int64
}

func NewMemberSignalStore(path string) *MemberSignalStore {
	return &MemberSignalStore{
		path:    strings.TrimSpace(path),
		byToken: map[string][]activeBankSignal{},
	}
}

func signalTTLSeconds(sigType string) int64 {
	switch sigType {
	case "NEW_DEVICE", "AUTH_CHANGE":
		return 24 * 3600
	case "CROSS_BORDER_FIRST", "NEAR_TIER_LIMIT":
		return 48 * 3600
	default:
		return 7 * 24 * 3600
	}
}

// PollNewSignals reads any newly appended lines from member-signals.jsonl, caches MEMBER_SIGNAL entries,
// and returns any INQUIRY events to feed straight into Wave3Evaluator.EvaluateInquiry.
func (s *MemberSignalStore) PollNewSignals(nowEpoch int64) []Wave3InquiryEvent {
	if s == nil || s.path == "" {
		return nil
	}
	info, err := os.Stat(s.path)
	if err != nil {
		s.readable = false
		return nil
	}
	s.readable = true
	if s.fileInfo != nil && !os.SameFile(s.fileInfo, info) {
		s.offset = 0
	}
	s.fileInfo = info
	if info.Size() < s.offset {
		s.offset = 0 // File was rotated/truncated
	}
	if info.Size() == s.offset {
		return nil
	}
	f, err := os.Open(s.path)
	if err != nil {
		s.readable = false
		return nil
	}
	defer f.Close()
	if s.offset > 0 {
		if _, err := f.Seek(s.offset, io.SeekStart); err != nil {
			s.readable = false
			return nil
		}
	}

	var inquiries []Wave3InquiryEvent
	reader := bufio.NewReaderSize(f, 512*1024)
	for count := 0; count < 500; count++ {
		line, readErr := reader.ReadSlice('\n')
		if readErr != nil {
			s.readable = readErr == io.EOF && len(line) == 0
			// Retain the offset before incomplete or oversized input for diagnosis/retry.
			break
		}
		s.offset += int64(len(line))
		var rec MemberSignalRecord
		if json.Unmarshal(line, &rec) != nil {
			continue
		}
		obsTime := time.Unix(nowEpoch, 0).UTC()
		if rec.ObservedAtUtc != "" {
			if parsed, perr := time.Parse(time.RFC3339, rec.ObservedAtUtc); perr == nil {
				obsTime = parsed
			}
		}
		kind := strings.ToUpper(strings.TrimSpace(rec.Kind))
		if kind == "INQUIRY" && rec.FromMember != "" && rec.ToMember != "" {
			inquiries = append(inquiries, Wave3InquiryEvent{
				TxTime:      obsTime,
				FromMember:  strings.TrimSpace(rec.FromMember),
				FromAccount: strings.TrimSpace(rec.FromAccountKey),
				ToMember:    strings.TrimSpace(rec.ToMember),
				ToAccount:   strings.TrimSpace(rec.ToAccountKey),
				Result:      strings.TrimSpace(rec.Result),
				QRType:      strings.TrimSpace(rec.QRType),
				Reference:   strings.TrimSpace(rec.Reference),
				AccountCcy:  strings.TrimSpace(rec.AccountCurrency),
			})
			continue
		}
		tok := normalizeHexToken(rec.EntityToken)
		sig := strings.ToUpper(strings.TrimSpace(rec.SignalType))
		if tok == "" || sig == "" {
			continue
		}
		exp := obsTime.Unix() + signalTTLSeconds(sig)
		if exp <= nowEpoch {
			continue
		}
		s.byToken[tok] = append(s.byToken[tok], activeBankSignal{
			signalType: sig,
			sourceBank: strings.TrimSpace(rec.SourceBank),
			expiresAt:  exp,
		})
	}
	if nowEpoch-s.lastPrune >= 300 {
		s.prune(nowEpoch)
	}
	return inquiries
}

func (s *MemberSignalStore) prune(nowEpoch int64) {
	s.lastPrune = nowEpoch
	for tok, list := range s.byToken {
		kept := list[:0]
		for _, item := range list {
			if item.expiresAt > nowEpoch {
				kept = append(kept, item)
			}
		}
		if len(kept) == 0 {
			delete(s.byToken, tok)
		} else {
			s.byToken[tok] = kept
		}
	}
}

func (s *MemberSignalStore) activeSignalsFor(fullHash string, nowEpoch int64) []activeBankSignal {
	if s == nil || len(fullHash) < 12 {
		return nil
	}
	var out []activeBankSignal
	for _, key := range []string{fullHash, fullHash[:12]} {
		for _, item := range s.byToken[key] {
			if item.expiresAt > nowEpoch {
				out = append(out, item)
			}
		}
	}
	return out
}

// ApplyMemberSignals overlays Phase 6.2 Member Bank Intelligence rules (R011, R012, R013, R031, R035, R049, R050, C008)
// strictly in ALERT_ONLY mode with unified 15-minute cooldown protection.
func (e *Wave2Evaluator) ApplyMemberSignals(store *MemberSignalStore, ev Wave1Event, dec Wave1Decision) Wave1Decision {
	if store == nil || len(store.byToken) == 0 {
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
	sSigs := store.activeSignalsFor(sHash, ts)
	rSigs := store.activeSignalsFor(rHash, ts)
	if len(sSigs) == 0 && len(rSigs) == 0 {
		return dec
	}

	hasSig := func(list []activeBankSignal, typ string) int {
		banks := map[string]struct{}{}
		cnt := 0
		for _, x := range list {
			if x.signalType == typ {
				cnt++
				if x.sourceBank != "" {
					banks[x.sourceBank] = struct{}{}
				}
			}
		}
		if len(banks) > cnt {
			return len(banks)
		}
		return cnt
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

	lak := ev.AmountMinor / 100
	sigBanks := map[string]struct{}{}
	for _, x := range append(append([]activeBankSignal{}, sSigs...), rSigs...) {
		if x.sourceBank != "" {
			sigBanks[x.sourceBank] = struct{}{}
		}
	}

	// R011: Multiple fraud reports (>= 2 reports on sender or receiver)
	rReports := hasSig(sSigs, "FRAUD_REPORT") + hasSig(rSigs, "FRAUD_REPORT")
	if rReports >= 2 {
		addRule("R011", "R011_MULTIPLE_MEMBER_FRAUD_REPORTS", 100)
	}
	// R012: Active open fraud case at a member bank
	if hasSig(sSigs, "OPEN_CASE") > 0 || hasSig(rSigs, "OPEN_CASE") > 0 {
		addRule("R012", "R012_OPEN_MEMBER_BANK_CASE", 80)
	}
	// R013: Prior account suspension history
	if hasSig(sSigs, "PRIOR_SUSPENSION") > 0 || hasSig(rSigs, "PRIOR_SUSPENSION") > 0 {
		addRule("R013", "R013_PRIOR_ACCOUNT_SUSPENSION", 70)
	}
	// R031: First-time cross-border / foreign currency corridor
	if hasSig(sSigs, "CROSS_BORDER_FIRST") > 0 && lak >= 20_000_000 {
		addRule("R031", "R031_FIRST_CROSS_BORDER_CORRIDOR", 50)
	}
	// R035: Transfer near account tier ceiling
	if hasSig(sSigs, "NEAR_TIER_LIMIT") > 0 && lak >= 20_000_000 {
		addRule("R035", "R035_NEAR_ACCOUNT_TIER_LIMIT", 50)
	}
	// R049: New / unrecognized device hash on sender
	hasNewDev := hasSig(sSigs, "NEW_DEVICE") > 0
	if hasNewDev {
		addRule("R049", "R049_NEW_UNRECOGNIZED_DEVICE", 45)
	}
	// R050: Recent password / PIN / MFA authentication change on sender
	hasAuthChg := hasSig(sSigs, "AUTH_CHANGE") > 0
	if hasAuthChg {
		addRule("R050", "R050_RECENT_AUTH_CREDENTIAL_CHANGE", 45)
	}
	// C008: ATO Compound — New Device + Auth Change + High Amount (>= 10M LAK)
	if hasNewDev && hasAuthChg && lak >= 10_000_000 {
		addRule("C008", "C008_NEW_DEVICE_AUTH_CHANGE_HIGH_AMOUNT", 100)
	}

	if !changed {
		return dec
	}
	if len(sigBanks) > 0 {
		reasons = append(reasons, fmt.Sprintf("FACT:SIG_BANKS=%s", joinSortedLimited(sigBanks, 6)))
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
		if alertEntity == "" {
			alertEntity = rHash
		}
		if alertEntity != "" {
			cdKey := "MSIG|" + alertEntity
			if prev, ok := e.lastAlertEpoch[cdKey]; ok && (ts-prev) < int64(e.policy.Wave1.EpisodeCooldownSeconds) {
				dec.CooldownSuppressed = true
			} else {
				e.lastAlertEpoch[cdKey] = ts
				dec.AlertEntityHash = alertEntity
				dec.AlertEligible = true
				dec.AlertAction = wave1AlertAction
			}
		}
	}
	return dec
}
