package observations

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testWave2Policy(t *testing.T) *Wave2Policy {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "infra", "wave2-bcel-policy.candidate.json"))
	if err != nil {
		t.Fatalf("read wave2 candidate policy: %v", err)
	}
	pol, _, err := ParseWave2Policy(raw)
	if err != nil {
		t.Fatalf("parse wave2 policy: %v", err)
	}
	return pol
}

func TestCoreTrainingAllMembersAndBaselineRoundTrip(t *testing.T) {
	pol := testWave2Policy(t)
	trainer := NewWave2Evaluator(pol)

	// Before EnableAllMembers, LDB -> JDB is outside BCEL-only policy scope.
	evLdbJdb := Wave1Event{
		SourceID:    "1",
		TxTime:      time.Date(2026, 12, 10, 10, 0, 0, 0, wave1LaoZone),
		FromMember:  "LDB",
		FromAccount: "ldb-sender-01",
		ToMember:    "JDB",
		ToAccount:   "jdb-recv-01",
		AmountMinor: 500_000 * 100, // 500,000 LAK
		Currency:    "LAK",
		Result:      "OK",
	}
	trainer.RecordDraftSampleOnly(evLdbJdb)
	if len(trainer.w1.draftSamples) != 0 {
		t.Fatalf("expected BCEL-only trainer to ignore LDB->JDB before EnableAllMembers")
	}

	// Enable all 27 LAPNet members
	cnt := trainer.EnableAllMembers(nil)
	if cnt < 27 {
		t.Fatalf("expected >= 27 LAPNet members enabled, got %d", cnt)
	}

	// Train 5 normal daytime transfers for LDB sender (500k LAK median) -> JDB recv-01
	baseDay := time.Date(2026, 12, 1, 10, 0, 0, 0, wave1LaoZone)
	for i := 0; i < 5; i++ {
		ev := evLdbJdb
		ev.TxTime = baseDay.Add(time.Duration(i) * 24 * time.Hour)
		trainer.RecordDraftSampleOnly(ev)
	}
	trainer.FreezeBaseline()

	// Save & reload baseline snapshot into a fresh evaluator (simulates shadow-worker restart)
	snapPath := filepath.Join(t.TempDir(), "shadow-baseline-v1.json.gz")
	saved, err := trainer.SaveBaselineSnapshot(snapPath, "HISTORICAL_PG_21D", 5)
	if err != nil {
		t.Fatalf("save baseline snapshot: %v", err)
	}
	if len(saved.SenderMedians) != 1 || len(saved.RecvMedians) != 1 {
		t.Fatalf("unexpected snapshot counts: senders=%d recvs=%d", len(saved.SenderMedians), len(saved.RecvMedians))
	}

	live := NewWave2Evaluator(pol)
	live.EnableAllMembers(nil)
	loaded, err := live.LoadBaselineSnapshot(snapPath)
	if err != nil {
		t.Fatalf("load baseline snapshot: %v", err)
	}
	if loaded.Contract != CoreBaselineContract || loaded.TrainedTransfers != 5 {
		t.Fatalf("unexpected loaded snapshot header: %+v", loaded)
	}

	// Test 1: C002 + R003 + R005 + R029 fires on late-night 120M LAK to brand-new recipient (LDB -> APB)
	atoTime := time.Date(2026, 12, 26, 2, 15, 0, 0, wave1LaoZone) // 02:15 UTC+7 + 21d after Dec 5 -> also triggers R027!
	atoEv := Wave2Event{
		Wave1Event: Wave1Event{
			SourceID:    "999",
			TxTime:      atoTime,
			FromMember:  "LDB",
			FromAccount: "ldb-sender-01",
			ToMember:    "APB",
			ToAccount:   "apb-unseen-99",
			AmountMinor: 120_000_000 * 100, // 120M LAK (> 20x 500k median & >= 100M)
			Currency:    "LAK",
			Result:      "OK",
		},
	}
	dec := live.Evaluate(atoEv, false)
	if !dec.AlertEligible || dec.Score != 100 || dec.BlockingEnabled {
		t.Fatalf("expected Score=100 ALERT_ONLY for C002 night ATO, got %+v", dec)
	}
	has := map[string]bool{}
	for _, r := range dec.MatchedRules {
		has[r] = true
	}
	for _, want := range []string{"C002", "R003", "R005", "R027", "R029"} {
		if !has[want] {
			t.Fatalf("expected rule %s in matched rules %v", want, dec.MatchedRules)
		}
	}

	// Test 2: R034 (receive-only account jdb-recv-01 suddenly sends 60M LAK) + R028 check
	shiftEv := Wave2Event{
		Wave1Event: Wave1Event{
			SourceID:    "1000",
			TxTime:      time.Date(2026, 12, 26, 11, 0, 0, 0, wave1LaoZone),
			FromMember:  "JDB",
			FromAccount: "jdb-recv-01",
			ToMember:    "BCEL",
			ToAccount:   "bcel-dest-02",
			AmountMinor: 60_000_000 * 100,
			Currency:    "LAK",
			Result:      "OK",
		},
	}
	decShift := live.Evaluate(shiftEv, false)
	foundR034 := false
	for _, r := range decShift.MatchedRules {
		if r == "R034" {
			foundR034 = true
		}
	}
	if !foundR034 {
		t.Fatalf("expected R034 for receive-only account shifting to send, got %v", decShift.MatchedRules)
	}
}

func TestCoreOnlineContinuousLearningZeroLeakage(t *testing.T) {
	pol := testWave2Policy(t)
	eval := NewWave2Evaluator(pol)
	eval.EnableAllMembers(nil)
	ol := eval.EnableOnlineLearning(0)

	t0 := time.Date(2026, 12, 25, 14, 0, 0, 0, wave1LaoZone)
	// First 3 normal transfers of 200,000 LAK from Umoney.MB -> LDB
	for i := 0; i < 3; i++ {
		ev := Wave1Event{
			SourceID:    "u1",
			TxTime:      t0.Add(time.Duration(i*10) * time.Minute),
			FromMember:  "Umoney.MB",
			FromAccount: "umoney-user-77",
			ToMember:    "LDB",
			ToAccount:   "ldb-friend-1",
			AmountMinor: 200_000 * 100,
			Currency:    "LAK",
			Result:      "OK",
		}
		d := eval.Evaluate(Wave2Event{Wave1Event: ev}, false)
		if d.AlertEligible {
			t.Fatalf("normal tx #%d should not alert: %+v", i+1, d)
		}
		eval.LearnOnlineEvent(ol, ev)
	}

	// Now at 02:30 AM, account suddenly sends 110M LAK to brand-new account -> C002 wakes up automatically!
	nightAto := Wave1Event{
		SourceID:    "u4",
		TxTime:      time.Date(2026, 12, 26, 2, 30, 0, 0, wave1LaoZone),
		FromMember:  "Umoney.MB",
		FromAccount: "umoney-user-77",
		ToMember:    "BCEL",
		ToAccount:   "bcel-mule-99",
		AmountMinor: 110_000_000 * 100,
		Currency:    "LAK",
		Result:      "OK",
	}
	dAto := eval.Evaluate(Wave2Event{Wave1Event: nightAto}, false)
	if !dAto.AlertEligible || dAto.Score != 100 {
		t.Fatalf("expected online-learned C002 alert on tx #4, got %+v", dAto)
	}
	hasC002 := false
	for _, r := range dAto.MatchedRules {
		if r == "C002" {
			hasC002 = true
		}
	}
	if !hasC002 {
		t.Fatalf("expected C002 in matched rules, got %v", dAto.MatchedRules)
	}
}

func TestCoreFeedbackWatchlistRestrictionAndFalsePositiveLearning(t *testing.T) {
	pol := testWave2Policy(t)
	eval := NewWave2Evaluator(pol)
	eval.EnableAllMembers(nil)

	watchSenderHash := EntityHash("BCEL", "watch-acct-1")
	restrictedDestHash := EntityHash("JDB", "bad-dest-9")
	fpSenderHash := EntityHash("LDB", "noisy-payroll-5")

	fbPath := filepath.Join(t.TempDir(), "core-feedback.json")
	fbDoc := CoreFeedbackSnapshot{
		Contract:         CoreFeedbackContract,
		UpdatedAtUtc:     time.Now().UTC().Format(time.RFC3339),
		WatchlistTokens:  []string{watchSenderHash[:12]},
		RestrictedTokens: []string{restrictedDestHash[:12]},
		AllowlistTokens:  []string{fpSenderHash[:12]},
	}
	raw, _ := json.Marshal(fbDoc)
	if err := os.WriteFile(fbPath, raw, 0o600); err != nil {
		t.Fatalf("write feedback file: %v", err)
	}
	fb, err := LoadCoreFeedback(fbPath)
	if err != nil {
		t.Fatalf("load feedback: %v", err)
	}

	// 1. Restricted destination triggers R001 (Score 100, ALERT_ONLY, blockingEnabled=false)
	evRestr := Wave1Event{
		SourceID:    "f1",
		TxTime:      time.Date(2026, 12, 26, 10, 0, 0, 0, wave1LaoZone),
		FromMember:  "BCEL",
		FromAccount: "normal-user",
		ToMember:    "JDB",
		ToAccount:   "bad-dest-9",
		AmountMinor: 1_000_000 * 100,
		Currency:    "LAK",
		Result:      "OK",
	}
	d1 := eval.Evaluate(Wave2Event{Wave1Event: evRestr}, false)
	d1 = eval.ApplyCoreFeedback(fb, evRestr, d1)
	if !d1.AlertEligible || d1.Score != 100 || d1.BlockingEnabled {
		t.Fatalf("expected R001 alert for restricted destination, got %+v", d1)
	}
	if len(d1.MatchedRules) == 0 || d1.MatchedRules[0] != "R001" {
		t.Fatalf("expected R001 matched rule, got %v", d1.MatchedRules)
	}

	// 2. Watchlist sender + R029 night transfer (60 + 50 = 100) triggers R010 + R029 alert
	evWatch := Wave1Event{
		SourceID:    "f2",
		TxTime:      time.Date(2026, 12, 26, 2, 0, 0, 0, wave1LaoZone),
		FromMember:  "BCEL",
		FromAccount: "watch-acct-1",
		ToMember:    "LDB",
		ToAccount:   "ldb-target-2",
		AmountMinor: 110_000_000 * 100,
		Currency:    "LAK",
		Result:      "OK",
	}
	d2 := eval.Evaluate(Wave2Event{Wave1Event: evWatch}, false)
	d2 = eval.ApplyCoreFeedback(fb, evWatch, d2)
	if !d2.AlertEligible || d2.Score != 100 {
		t.Fatalf("expected R010+R029 alert for watchlist night transfer, got %+v", d2)
	}

	// 3. False-positive allowlisted sender suppresses noisy R002 burst, but NEVER suppresses ACCOUNT_BLOCKED_BY_LAW (R017)
	tBurst := time.Date(2026, 12, 26, 11, 0, 0, 0, wave1LaoZone)
	for i := 0; i < 16; i++ {
		evFP := Wave1Event{
			SourceID:    "fp",
			TxTime:      tBurst.Add(time.Duration(i) * time.Second),
			FromMember:  "LDB",
			FromAccount: "noisy-payroll-5",
			ToMember:    "BCEL",
			ToAccount:   "bcel-staff",
			AmountMinor: 500_000 * 100,
			Currency:    "LAK",
			Result:      "OK",
		}
		dFP := eval.Evaluate(Wave2Event{Wave1Event: evFP}, false)
		dFP = eval.ApplyCoreFeedback(fb, evFP, dFP)
		if dFP.AlertEligible {
			t.Fatalf("expected FP-allowlisted R002 burst to be suppressed at tx #%d, got %+v", i+1, dFP)
		}
	}

	evLaw := Wave1Event{
		SourceID:    "fp-law",
		TxTime:      tBurst.Add(2 * time.Minute),
		FromMember:  "LDB",
		FromAccount: "noisy-payroll-5",
		ToMember:    "BCEL",
		ToAccount:   "bcel-staff",
		AmountMinor: 500_000 * 100,
		Currency:    "LAK",
		Result:      "ACCOUNT_BLOCKED_BY_LAW",
	}
	dLaw := eval.Evaluate(Wave2Event{Wave1Event: evLaw}, false)
	dLaw = eval.ApplyCoreFeedback(fb, evLaw, dLaw)
	if !dLaw.AlertEligible {
		t.Fatalf("expected ACCOUNT_BLOCKED_BY_LAW (R017) to NEVER be suppressed by FP allowlist, got %+v", dLaw)
	}
}
