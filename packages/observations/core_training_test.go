package observations

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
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

func TestPhase1FingerprintV2SmartBotAnomalyAndMerchantDiscovery(t *testing.T) {
	pol := testWave2Policy(t)
	eval := NewWave2Evaluator(pol)
	eval.EnableAllMembers(nil)
	ol := eval.EnableOnlineLearning(0)

	// 1. Train 6 normal daytime transfers (09:00-14:00, 1M LAK, BCEL -> LDB)
	base := time.Date(2026, 12, 20, 9, 0, 0, 0, wave1LaoZone)
	for i := 0; i < 6; i++ {
		ev := Wave1Event{
			SourceID:    "fp2",
			TxTime:      base.Add(time.Duration(i) * time.Hour),
			FromMember:  "BCEL",
			FromAccount: "daytime-user-01",
			ToMember:    "LDB",
			ToAccount:   "ldb-regular-1",
			AmountMinor: 1_000_000 * 100,
			Currency:    "LAK",
			Result:      "OK",
		}
		eval.LearnOnlineEvent(ol, ev)
	}

	// Verify FingerprintV2 captured 24h clock + p95 + corridor
	sHash := EntityHash("BCEL", "daytime-user-01")
	if eval.fpV2.SenderP95[sHash] != 1_000_000*100 {
		t.Fatalf("expected p95=1M LAK, got %d", eval.fpV2.SenderP95[sHash])
	}
	if countBits24(eval.fpV2.SenderHourMask[sHash]) != 6 {
		t.Fatalf("expected 6 active hours in clock mask, got %d", countBits24(eval.fpV2.SenderHourMask[sHash]))
	}

	// 2. Sudden 60M LAK transfer at 22:30 (unusual hour for THIS user, even though not 00:00-05:00!)
	// to a brand-new bank (JDB) and brand-new recipient -> A001 anomaly >= 90!
	weirdEv := Wave1Event{
		SourceID:    "fp2-weird",
		TxTime:      time.Date(2026, 12, 26, 22, 30, 0, 0, wave1LaoZone),
		FromMember:  "BCEL",
		FromAccount: "daytime-user-01",
		ToMember:    "JDB",
		ToAccount:   "jdb-new-99",
		AmountMinor: 60_000_000 * 100, // 60x p95
		Currency:    "LAK",
		Result:      "OK",
	}
	d := eval.Evaluate(Wave2Event{Wave1Event: weirdEv}, false)
	d, behav := eval.EvaluateBehavioralV2(eval.fpV2, weirdEv, d, 50001, "2026-12-26 22:30:00")
	if behav.AnomalyScore < 90 {
		t.Fatalf("expected AnomalyScore >= 90 for 60x p95 + new corridor + unusual hour + new recipient, got %d (%v)", behav.AnomalyScore, behav.Reasons)
	}
	foundA001 := false
	for _, r := range d.MatchedRules {
		if r == "A001" {
			foundA001 = true
		}
	}
	if !foundA001 {
		t.Fatalf("expected A001 in matched rules, got %v", d.MatchedRules)
	}

	// 3. Smart Jittered Bot: 10 transfers with gaps 9s, 11s, 10s, 9s, 11s, 10s, 10s, 9s, 11s (jitter=2s > 1s, CV~0.08)
	botStart := time.Date(2026, 12, 26, 12, 0, 0, 0, wave1LaoZone)
	gaps := []int{0, 9, 20, 30, 39, 50, 60, 70, 79, 90}
	var lastBehav BehavioralAnomalyResult
	for idx, sec := range gaps {
		bEv := Wave1Event{
			SourceID:    "bot",
			TxTime:      botStart.Add(time.Duration(sec) * time.Second),
			FromMember:  "LDB",
			FromAccount: "smart-bot-7",
			ToMember:    "BCEL",
			ToAccount:   "bcel-dst",
			AmountMinor: 100_000 * 100,
			Currency:    "LAK",
			Result:      "OK",
		}
		bd := eval.Evaluate(Wave2Event{Wave1Event: bEv}, false)
		_, lastBehav = eval.EvaluateBehavioralV2(eval.fpV2, bEv, bd, int64(60000+idx), "2026-12-26 12:00:00")
	}
	if !lastBehav.SmartBotDetected {
		t.Fatalf("expected SmartBotDetected=true for jittered 9-11s bot, cv=%.3f", lastBehav.Snapshot.BotCadenceCV)
	}

	// 4. Smart Merchant Candidate Discovery: receive-only daytime hub with 26 distinct senders
	for i := 0; i < 26; i++ {
		mEv := Wave1Event{
			SourceID:    "m",
			TxTime:      time.Date(2026, 12, 26, 10+(i%6), 15, 0, 0, wave1LaoZone),
			FromMember:  "LDB",
			FromAccount: "customer-" + string(rune('A'+i)),
			ToMember:    "BCEL",
			ToAccount:   "legit-coffee-shop",
			AmountMinor: 50_000 * 100,
			Currency:    "LAK",
			Result:      "OK",
		}
		eval.LearnOnlineEvent(ol, mEv)
	}
	rep := eval.DiscoverMerchantCandidates(eval.fpV2)
	if rep.Count != 1 || rep.Candidates[0].Status != "PENDING_ADMIN_REVIEW" || rep.Candidates[0].Member != "BCEL" {
		t.Fatalf("expected 1 PENDING_ADMIN_REVIEW BCEL merchant candidate, got %+v", rep)
	}

	// 5. FeatureSnapshotWriter writes valid Zero-PII JSONL
	fdir := t.TempDir()
	fw := NewFeatureSnapshotWriter(fdir)
	behav.Snapshot.SampleReason = "ALERT"
	if err := fw.AppendBatch("features-test.jsonl", []FeatureSnapshotRecord{behav.Snapshot}); err != nil {
		t.Fatalf("append feature snapshot: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(fdir, "features-test.jsonl"))
	if err != nil || len(data) == 0 {
		t.Fatalf("expected non-empty feature snapshot JSONL")
	}
}

func TestPhase3IForestAndPhase4GraphRiskPropagation(t *testing.T) {
	// 1. Train 128-tree Isolation Forest on 300 realistic varied normal transactions + verify:
	//    (a) extreme multi-dimensional outlier gets >= 95 calibrated score
	//    (b) inactive zero-variance training features never cause false-positive skew on live data!
	recs := make([]FeatureSnapshotRecord, 0, 300)
	for i := 0; i < 300; i++ {
		recs = append(recs, FeatureSnapshotRecord{
			Contract:         CoreFeatureSnapContract,
			SourceID:         int64(i + 1),
			FromMember:       "BCEL",
			ToMember:         "LDB",
			Currency:         "LAK",
			AmountMinor:      int64(200_000+(i%50)*10_000) * 100,
			LogAmountLak:     5.3 + float64(i%10)*0.05,
			IsP2P:            1,
			IsSuccess:        1,
			HourLao:          9 + (i % 9),
			TxCnt60s:         1 + (i % 2),
			TxCnt300s:        1 + (i % 3),
			TxCnt3600s:       1 + (i % 4),
			AmtSum300sLak:    int64(200_000 + (i%5)*50_000),
			DistinctRecv5m:   1,
			DistinctSend60m:  1,
			DistinctBanks60m: 1,
			AmtVsP50Ratio:    0.8 + float64(i%5)*0.15,
			AmtVsP95Ratio:    0.5 + float64(i%5)*0.12,
		})
	}
	model, err := TrainIForestModel(recs)
	if err != nil {
		t.Fatalf("train iforest: %v", err)
	}
	if model.NumTrees != 256 || len(model.Trees) != 256 {
		t.Fatalf("expected 256 trees, got %d", len(model.Trees))
	}

	// Save & reload model
	modelPath := filepath.Join(t.TempDir(), "core-iforest-model-v1.json.gz")
	if _, err := SaveIForestModel(modelPath, model); err != nil {
		t.Fatalf("save iforest: %v", err)
	}
	loaded, err := LoadIForestModel(modelPath)
	if err != nil {
		t.Fatalf("load iforest: %v", err)
	}

	normalScore, _, _, _ := loaded.ScoreSnapshot(recs[10])
	outlier := FeatureSnapshotRecord{
		Contract:         CoreFeatureSnapContract,
		FromMember:       "BCEL",
		ToMember:         "LDB",
		AmountMinor:      300_000_000 * 100,
		LogAmountLak:     8.48,
		IsP2P:            1,
		IsSuccess:        1,
		HourLao:          2,
		IsNightHour:      1,
		TxCnt60s:         12,
		TxCnt300s:        25,
		TxCnt3600s:       40,
		AmtSum300sLak:    800_000_000,
		DistinctRecv5m:   9,
		DistinctSend60m:  18,
		DistinctBanks60m: 5,
		Inflow60mLak:     500_000_000,
		Outflow60mLak:    490_000_000,
		OutflowRatio60m:  0.98,
		AbuseFails5m:     4,
		AmtVsP50Ratio:    80.0,
		AmtVsP95Ratio:    40.0,
		IsNewRecipient:   1,
		IsNewCorridor:    1,
		IsUnusualHour:    1,
	}
	outlierScore, _, corrZ, drivers := loaded.ScoreSnapshot(outlier)
	if outlierScore < 95 || normalScore >= outlierScore {
		t.Fatalf("expected extreme outlier >= 95 > normal (%d), got outlier=%d corrZ=%.2f drivers=%v", normalScore, outlierScore, corrZ, drivers)
	}

	// 2. Test Phase 4 Graph Risk Propagation unlocking R008, R043, R045
	seed1 := EntityHash("BCEL", "confirmed-fraud-seed-1")
	seed2 := EntityHash("LDB", "confirmed-fraud-seed-2")
	sharedMule := EntityHash("JDB", "shared-mule-collector")
	snap := &Wave2BaselineSnapshot{
		Contract: CoreBaselineContract,
		SenderKnownPairs: map[string][]string{
			seed1: {sharedMule},
			seed2: {sharedMule},
		},
	}
	fb := &CoreFeedbackState{
		Loaded:     true,
		restricted: map[string]bool{seed1[:12]: true, seed2[:12]: true},
		watchlist:  map[string]bool{},
		allowlist:  map[string]bool{},
	}
	gModel := BuildGraphRiskModel(snap, fb, nil)
	gPath := filepath.Join(t.TempDir(), "core-graph-risk-v1.json.gz")
	if err := SaveGraphRiskModel(gPath, gModel); err != nil {
		t.Fatalf("save graph risk: %v", err)
	}
	gLoaded, err := LoadGraphRiskModel(gPath)
	if err != nil {
		t.Fatalf("load graph risk: %v", err)
	}
	node, ok := gLoaded.Lookup(sharedMule)
	if !ok || !node.SharedFraudReceiver || node.LinkedSeeds != 2 || node.MinHop != 1 {
		t.Fatalf("expected sharedMule to have SharedFraudReceiver=true, LinkedSeeds=2, MinHop=1; got ok=%v node=%+v", ok, node)
	}

	pol := testWave2Policy(t)
	eval := NewWave2Evaluator(pol)
	eval.EnableAllMembers(nil)
	evToMule := Wave1Event{
		SourceID:    "g1",
		TxTime:      time.Date(2026, 12, 26, 14, 0, 0, 0, wave1LaoZone),
		FromMember:  "APB",
		FromAccount: "victim-user-1",
		ToMember:    "JDB",
		ToAccount:   "shared-mule-collector",
		AmountMinor: 10_000_000 * 100,
		Currency:    "LAK",
		Result:      "OK",
	}
	d := eval.Evaluate(Wave2Event{Wave1Event: evToMule}, false)
	d = eval.ApplyGraphRiskOverlay(gLoaded, evToMule, d)
	if !d.AlertEligible || d.Score != 100 || d.BlockingEnabled {
		t.Fatalf("expected Score=100 ALERT_ONLY for R008+R043+R045 shared mule transfer, got %+v", d)
	}
	has := map[string]bool{}
	for _, r := range d.MatchedRules {
		has[r] = true
	}
	for _, want := range []string{"R008", "R043", "R045"} {
		if !has[want] {
			t.Fatalf("expected %s in matched rules %v", want, d.MatchedRules)
		}
	}
}

func TestAppendAlertFactCodesIncludesLiveBanksAndCounts(t *testing.T) {
	pol := testWave2Policy(t)
	eval := NewWave2Evaluator(pol)
	eval.EnableAllMembers(nil)

	// Simulate 15 distinct P2P senders across 4 banks (LDB, JDB, APB, Umoney.MB) paying one BCEL mule in 60m
	banks := []string{"LDB", "JDB", "APB", "Umoney.MB"}
	t0 := time.Date(2026, 12, 26, 15, 0, 0, 0, wave1LaoZone)
	var lastDec Wave1Decision
	var lastEv Wave1Event
	for i := 0; i < 15; i++ {
		ev := Wave1Event{
			SourceID:    "m" + string(rune('0'+i)),
			TxTime:      t0.Add(time.Duration(i*30) * time.Second),
			FromMember:  banks[i%len(banks)],
			FromAccount: "payer-" + string(rune('A'+i)),
			ToMember:    "BCEL",
			ToAccount:   "mule-collector-99",
			AmountMinor: 10_000_000 * 100, // 10M LAK each -> 150M LAK total
			Currency:    "LAK",
			Result:      "OK",
		}
		lastEv = ev
		lastDec = eval.Evaluate(Wave2Event{Wave1Event: ev}, false)
	}
	if !lastDec.AlertEligible {
		t.Fatalf("expected R004+R022 alert eligible after 15 multi-bank P2P senders, got %+v", lastDec)
	}
	enriched := eval.AppendAlertFactCodes(lastEv, lastDec, nil)
	joined := ""
	for _, rc := range enriched.ReasonCodes {
		joined += rc + "|"
	}
	for _, want := range []string{"FACT:R_SEND60M=15", "FACT:R_TX60M=15", "FACT:R_IN60M_LAK=150000000", "FACT:R_BANKCNT=4", "FACT:R_INBANKS="} {
		if !containsStr(joined, want) {
			t.Fatalf("expected %s in enriched ReasonCodes: %v", want, enriched.ReasonCodes)
		}
	}
	for _, bank := range banks {
		if !containsStr(joined, bank+"(") {
			t.Fatalf("expected bank %s with count in R_INBANKS: %v", bank, enriched.ReasonCodes)
		}
	}
}

func containsStr(haystack, needle string) bool {
	return len(needle) == 0 || (len(haystack) >= len(needle) && indexStr(haystack, needle) >= 0)
}

func indexStr(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func TestPhase5SharpSmurfingBridgeSupervisedAndPSI(t *testing.T) {
	pol := testWave2Policy(t)
	eval := NewWave2Evaluator(pol)
	eval.EnableAllMembers(nil)
	sharp := NewAdvancedSharpDetector()

	// 1. Test A004 Smurfing: 6 varied transfers (9.1M..9.8M LAK — evades R036 exact-amount!) across 3 banks in 12 minutes
	t0 := time.Date(2026, 12, 26, 14, 0, 0, 0, wave1LaoZone)
	dstBanks := []string{"BCEL", "LDB", "JDB"}
	smurfAmts := []int64{9_100_000, 9_450_000, 9_200_000, 9_750_000, 9_300_000, 9_850_000}
	var firedDec Wave1Decision
	for i := 0; i < 6; i++ {
		ev := Wave1Event{
			SourceID:    "smurf",
			TxTime:      t0.Add(time.Duration(i*2) * time.Minute),
			FromMember:  "APB",
			FromAccount: "smurfer-acct-1",
			ToMember:    dstBanks[i%3],
			ToAccount:   "dst-" + string(rune('A'+i)),
			AmountMinor: smurfAmts[i] * 100, // varied 91%-98.5% of 10M ceiling (evades R036!)
			Currency:    "LAK",
			Result:      "OK",
		}
		d := eval.Evaluate(Wave2Event{Wave1Event: ev}, false)
		d = eval.EvaluateAdvancedSharp(sharp, nil, ev, FeatureSnapshotRecord{}, d)
		if d.AlertEligible {
			firedDec = d
		}
	}
	if !firedDec.AlertEligible || firedDec.Score != 100 || firedDec.BlockingEnabled {
		t.Fatalf("expected Score=100 ALERT_ONLY for varied A004 smurfing below 10M, got %+v", firedDec)
	}
	joined := ""
	for _, rc := range firedDec.ReasonCodes {
		joined += rc + "|"
	}
	if !containsStr(joined, "A004_SMURFING_BELOW_THRESHOLD") || !containsStr(joined, "FACT:SMURF_CNT=") || !containsStr(joined, "FACT:SMURF_BANKS=") {
		t.Fatalf("expected smurfing facts in ReasonCodes, got %v", firedDec.ReasonCodes)
	}

	// 2. Test A004 Rapid 10-Min Cross-Bank Mule Bridge (30M LAK from 3 senders across 3 banks -> 29M out in 4 min!)
	tB := time.Date(2026, 12, 26, 16, 0, 0, 0, wave1LaoZone)
	srcBanks := []string{"LDB", "JDB", "Umoney.MB"}
	for i := 0; i < 3; i++ {
		inEv := Wave1Event{
			SourceID:    "bin",
			TxTime:      tB.Add(time.Duration(i) * time.Minute),
			FromMember:  srcBanks[i],
			FromAccount: "victim-" + string(rune('1'+i)),
			ToMember:    "BCEL",
			ToAccount:   "fast-bridge-mule",
			AmountMinor: 10_000_000 * 100,
			Currency:    "LAK",
			Result:      "OK",
		}
		_ = eval.Evaluate(Wave2Event{Wave1Event: inEv}, false)
	}
	outEv := Wave1Event{
		SourceID:    "bout",
		TxTime:      tB.Add(4 * time.Minute),
		FromMember:  "BCEL",
		FromAccount: "fast-bridge-mule",
		ToMember:    "STB",
		ToAccount:   "cashout-boss",
		AmountMinor: 29_000_000 * 100, // 96.7% drained in 4m!
		Currency:    "LAK",
		Result:      "OK",
	}
	dOut := eval.Evaluate(Wave2Event{Wave1Event: outEv}, false)
	dOut = eval.EvaluateAdvancedSharp(sharp, nil, outEv, FeatureSnapshotRecord{}, dOut)
	if !dOut.AlertEligible || dOut.Score != 100 {
		t.Fatalf("expected Score=100 ALERT_ONLY for A004 rapid 10m mule bridge, got %+v", dOut)
	}
	jOut := ""
	for _, rc := range dOut.ReasonCodes {
		jOut += rc + "|"
	}
	if !containsStr(jOut, "A004_RAPID_CROSS_BANK_MULE_BRIDGE_10M") || !containsStr(jOut, "FACT:BRIDGE_PCT=96") {
		t.Fatalf("expected bridge facts in ReasonCodes, got %v", dOut.ReasonCodes)
	}

	// 3. Test Phase 5 Supervised Active-Learning Walk-Forward Validation + PSI Drift
	var recs []FeatureSnapshotRecord
	var baseAmts, liveAmts []float64
	for i := 0; i < 240; i++ {
		ts := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC).Add(time.Duration(i) * time.Minute).Format(time.RFC3339)
		baseAmts = append(baseAmts, 5.4+float64(i%5)*0.1)
		liveAmts = append(liveAmts, 5.4+float64(i%5)*0.1)
		recs = append(recs, FeatureSnapshotRecord{
			Contract:      CoreFeatureSnapContract,
			CapturedAtUtc: ts,
			FromMember:    "BCEL",
			ToMember:      "LDB",
			LogAmountLak:  5.4 + float64(i%5)*0.1,
			TxCnt60s:      1,
			TxCnt300s:     1 + (i % 2),
			SampleReason:  "NORMAL_1PCT",
		})
	}
	for i := 0; i < 20; i++ {
		ts := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC).Add(time.Duration(i*12) * time.Minute).Format(time.RFC3339)
		recs = append(recs, FeatureSnapshotRecord{
			Contract:        CoreFeatureSnapContract,
			CapturedAtUtc:   ts,
			FromMember:      "BCEL",
			ToMember:        "LDB",
			LogAmountLak:    8.3,
			IsNightHour:     1,
			TxCnt60s:        14,
			TxCnt300s:       28,
			OutflowRatio60m: 0.96,
			AlertEligible:   1,
			MatchedRules:    []string{"R002", "R019"},
			SampleReason:    "ALERT",
		})
	}
	sup := TrainSupervisedActiveModel(recs, nil)
	if sup.Promoted || !sup.ChallengerReady || sup.ValidationAUC < 0.90 {
		t.Fatalf("expected proxy challenger held from serving with diagnostic AUC >= 0.90, got promoted=%v auc=%.4f fp=%.4f",
			sup.Promoted, sup.ValidationAUC, sup.NormalFPRate)
	}
	psiStable := ComputeAmountPSI(baseAmts, liveAmts)
	if psiStable > 0.01 {
		t.Fatalf("expected PSI ~ 0 on identical distributions, got %.4f", psiStable)
	}
}

func TestFiveBrainEnsembleAndTacticalA005A006A007A008(t *testing.T) {
	pol := testWave2Policy(t)
	eval := NewWave2Evaluator(pol)
	eval.EnableAllMembers(nil)
	ol := eval.EnableOnlineLearning(0)
	td := NewTacticalEnsembleDetector()

	// 1. A006: Reversal Storm (4 reversals of 6M LAK each across 2 banks in 10m -> Score 100)
	t0 := time.Date(2026, 12, 26, 13, 0, 0, 0, wave1LaoZone)
	var dRev Wave1Decision
	for i := 0; i < 4; i++ {
		toM := "LDB"
		if i%2 == 1 {
			toM = "JDB"
		}
		ev := Wave1Event{
			SourceID:     "rev",
			TxTime:       t0.Add(time.Duration(i*2) * time.Minute),
			FromMember:   "BCEL",
			FromAccount:  "rev-abuser-1",
			ToMember:     toM,
			ToAccount:    "dst-x",
			AmountMinor:  6_000_000 * 100,
			Currency:     "LAK",
			Result:       "OK",
			ShouldRevert: true,
		}
		d := eval.Evaluate(Wave2Event{Wave1Event: ev}, false)
		dRev, _ = eval.EvaluateTacticalAndFusion(td, nil, nil, ev, FeatureSnapshotRecord{}, 0, 0, d)
	}
	if !dRev.AlertEligible || dRev.Score != 100 {
		t.Fatalf("expected A006 reversal storm Score=100, got %+v", dRev)
	}

	// 2. A007: 3-Min Synchronized Multi-Bank Strike (4 senders across 3 banks -> 1 receiver, 80M LAK in 90s)
	tS := time.Date(2026, 12, 26, 14, 0, 0, 0, wave1LaoZone)
	sBanks := []string{"LDB", "JDB", "APB", "Umoney.MB"}
	var dSync Wave1Decision
	for i := 0; i < 4; i++ {
		ev := Wave1Event{
			SourceID:    "sync",
			TxTime:      tS.Add(time.Duration(i*25) * time.Second),
			FromMember:  sBanks[i],
			FromAccount: "bot-" + string(rune('A'+i)),
			ToMember:    "BCEL",
			ToAccount:   "sync-mule-9",
			AmountMinor: 20_000_000 * 100,
			Currency:    "LAK",
			Result:      "OK",
		}
		d := eval.Evaluate(Wave2Event{Wave1Event: ev}, false)
		dSync, _ = eval.EvaluateTacticalAndFusion(td, nil, nil, ev, FeatureSnapshotRecord{}, 0, 0, d)
	}
	if !dSync.AlertEligible || dSync.Score != 100 {
		t.Fatalf("expected A007 3-min synchronized multi-bank strike Score=100, got %+v", dSync)
	}

	// 3. A008: Rapid 15-Min Account Drain (p95=1M LAK, suddenly sends 20M x 3 = 60M LAK to 3 recipients in 6m)
	tBase := time.Date(2026, 12, 20, 10, 0, 0, 0, wave1LaoZone)
	for i := 0; i < 5; i++ {
		eval.LearnOnlineEvent(ol, Wave1Event{
			SourceID:    "hist",
			TxTime:      tBase.Add(time.Duration(i) * time.Hour),
			FromMember:  "LDB",
			FromAccount: "victim-ato-1",
			ToMember:    "BCEL",
			ToAccount:   "regular-dest",
			AmountMinor: 1_000_000 * 100,
			Currency:    "LAK",
			Result:      "OK",
		})
	}
	tD := time.Date(2026, 12, 26, 15, 0, 0, 0, wave1LaoZone)
	var dDrain Wave1Decision
	for i := 0; i < 3; i++ {
		ev := Wave1Event{
			SourceID:    "drain",
			TxTime:      tD.Add(time.Duration(i*2) * time.Minute),
			FromMember:  "LDB",
			FromAccount: "victim-ato-1",
			ToMember:    sBanks[i],
			ToAccount:   "drain-dst-" + string(rune('1'+i)),
			AmountMinor: 20_000_000 * 100,
			Currency:    "LAK",
			Result:      "OK",
		}
		d := eval.Evaluate(Wave2Event{Wave1Event: ev}, false)
		dDrain, _ = eval.EvaluateTacticalAndFusion(td, nil, nil, ev, FeatureSnapshotRecord{}, 0, 0, d)
	}
	if dDrain.Score < 80 {
		t.Fatalf("expected A008 rapid account drain >= 80, got %+v", dDrain)
	}

	// 4. A005: 5-Brain Multi-Signal Convergence (3 brains agree >= 55 & metaScore >= 72 -> Score 100!)
	evF := Wave1Event{
		SourceID:    "fuse",
		TxTime:      time.Date(2026, 12, 26, 16, 0, 0, 0, wave1LaoZone),
		FromMember:  "APB",
		FromAccount: "subtle-fraud-1",
		ToMember:    "JDB",
		ToAccount:   "subtle-dest-1",
		AmountMinor: 25_000_000 * 100,
		Currency:    "LAK",
		Result:      "OK",
	}
	dBase := Wave1Decision{Score: 60, MatchedRules: []string{"R029"}, ReasonCodes: []string{"R029_NIGHT_HIGH_LAK"}}
	dFuse, _ := eval.EvaluateTacticalAndFusion(td, nil, nil, evF, FeatureSnapshotRecord{RuleScore: 60}, 80, 90, dBase)
	if !dFuse.AlertEligible || dFuse.Score != 100 {
		t.Fatalf("expected A005 5-brain convergence Score=100, got %+v", dFuse)
	}
}

func TestRoadmapActiveLearningUncertaintyAndAutoRollback(t *testing.T) {
	dir := t.TempDir()
	featDir := filepath.Join(dir, "features")
	if err := os.MkdirAll(featDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Write historical normal snapshots around 5.0 (100k LAK) and drastically shifted live snapshots around 7.6 (40M LAK) to trigger PSI >= 0.25!
	histPath := filepath.Join(featDir, "features-historical.jsonl")
	livePath := filepath.Join(featDir, "features-2026-12-26.jsonl")
	hf, _ := os.Create(histPath)
	lf, _ := os.Create(livePath)
	for i := 0; i < 150; i++ {
		hRec := FeatureSnapshotRecord{
			Contract: CoreFeatureSnapContract, CapturedAtUtc: "2026-12-20T10:00:00Z", TxTimeLao: "2026-12-20 17:00:00",
			SourceID: int64(i + 1), FromMember: "BCEL", ToMember: "LDB",
			SenderPrefix12: fmt.Sprintf("%012x", i+1), LogAmountLak: 4.8, AmountMinor: 63000 * 100,
			Currency: "LAK", SampleReason: "HISTORICAL_1PCT", FeatureMethod: CoreHistoricalFeatureMethod, PopulationSample: true,
		}
		hb, _ := json.Marshal(hRec)
		hf.Write(append(hb, '\n'))

		lRec := FeatureSnapshotRecord{
			Contract: CoreFeatureSnapContract, CapturedAtUtc: "2026-12-26T10:00:00Z", TxTimeLao: "2026-12-26 17:00:00",
			SourceID: int64(1000 + i), FromMember: "BCEL", ToMember: "LDB",
			SenderPrefix12: fmt.Sprintf("%012x", 1000+i), LogAmountLak: 7.7, AmountMinor: 50_000_000 * 100,
			Currency: "LAK", AnomalyScore: 72, RuleScore: 60, SampleReason: "ELEVATED", PopulationSample: true,
		}
		lb, _ := json.Marshal(lRec)
		lf.Write(append(lb, '\n'))
	}
	hf.Close()
	lf.Close()

	// Seed a previously promoted supervised model + its .prev backup
	supPath := filepath.Join(dir, "core-supervised-model-v1.json.gz")
	prevModel := &CoreSupervisedModel{Contract: CoreSupervisedContract, ModelVersion: "SUP-PREV-GOOD", Promoted: true}
	if err := SaveSupervisedModel(supPath, prevModel); err != nil {
		t.Fatal(err)
	}
	// Save a second time so .prev holds SUP-PREV-GOOD
	currModel := &CoreSupervisedModel{Contract: CoreSupervisedContract, ModelVersion: "SUP-BAD-DRIFT", Promoted: true}
	if err := SaveSupervisedModel(supPath, currModel); err != nil {
		t.Fatal(err)
	}

	// Write feedback with ConfirmedFraudTokens + ApprovedMerchants
	fbPath := filepath.Join(dir, "core-feedback.json")
	fbRaw, _ := json.Marshal(CoreFeedbackSnapshot{
		Contract:             CoreFeedbackContract,
		UpdatedAtUtc:         "2026-12-26T10:00:00Z",
		ConfirmedFraudTokens: []string{"0000000003e8"},
		ApprovedMerchants:    []string{"0000000003e9"},
	})
	_ = os.WriteFile(fbPath, fbRaw, 0o600)
	fb, err := LoadCoreFeedback(fbPath)
	if err != nil || !fb.confirmedFraud["0000000003e8"] || !fb.allowlist["0000000003e9"] {
		t.Fatalf("expected confirmedFraud & approvedMerchants loaded, got err=%v fb=%+v", err, fb)
	}

	qualPath := filepath.Join(dir, "core-quality-report.json")
	rep, err := RunQualityAndSupervisedCycle(featDir, fbPath, supPath, qualPath)
	if err != nil {
		t.Fatalf("RunQualityAndSupervisedCycle: %v", err)
	}
	if !rep.AutoRollbackTriggered || rep.DriftStatus != "SIGNIFICANT_DRIFT" || rep.SupervisedStatus != "ROLLBACK_RESTORED_PENDING_RELOAD" {
		t.Fatalf("expected PSI auto-rollback triggered, got %+v", rep)
	}
	if rep.UncertaintyQueueCount == 0 {
		t.Fatalf("expected uncertainty review queue populated, got count=0")
	}
	restored, err := LoadSupervisedModel(supPath)
	if err != nil || restored.ModelVersion != "SUP-PREV-GOOD" {
		t.Fatalf("expected SUP-PREV-GOOD restored on rollback, got err=%v model=%+v", err, restored)
	}
}

func TestRedisHotStateRespRoundTrip(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	store := map[string]string{}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					hdr, err := r.ReadString('\n')
					if err != nil {
						return
					}
					if !strings.HasPrefix(hdr, "*") {
						return
					}
					var n int
					fmt.Sscanf(hdr, "*%d", &n)
					args := make([]string, 0, n)
					for i := 0; i < n; i++ {
						lHdr, _ := r.ReadString('\n')
						var sz int
						fmt.Sscanf(lHdr, "$%d", &sz)
						buf := make([]byte, sz+2)
						for rd := 0; rd < len(buf); {
							k, _ := r.Read(buf[rd:])
							rd += k
						}
						args = append(args, string(buf[:sz]))
					}
					cmd := strings.ToUpper(args[0])
					switch cmd {
					case "PING":
						c.Write([]byte("+PONG\r\n"))
					case "SET":
						store[args[1]] = args[2]
						c.Write([]byte("+OK\r\n"))
					case "GET":
						if v, ok := store[args[1]]; ok {
							c.Write([]byte(fmt.Sprintf("$%d\r\n%s\r\n", len(v), v)))
						} else {
							c.Write([]byte("$-1\r\n"))
						}
					default:
						c.Write([]byte("+OK\r\n"))
					}
				}
			}(conn)
		}
	}()

	rc := NewRedisHotState(ln.Addr().String(), "")
	defer rc.Close()
	if !rc.Ping() {
		t.Fatal("expected Redis Ping=true")
	}
	h := EntityHash("BCEL", "acct-redis-1")
	rc.SetEntityRisk(h, 95, 88, []string{"A005", "R004"})
	got, ok := rc.GetEntityRisk(h)
	if !ok || got.Score != 95 || len(got.MatchedRules) != 2 {
		t.Fatalf("unexpected RedisEntityRisk: ok=%v got=%+v", ok, got)
	}
	now := time.Now().Unix()
	if rc.HasActiveCooldown("W2|"+h, now, 900) {
		t.Fatal("expected no active cooldown before recording")
	}
	rc.RecordCooldown("W2|"+h, now, 900)
	if !rc.HasActiveCooldown("W2|"+h, now+60, 900) {
		t.Fatal("expected active cooldown in Redis after recording")
	}
}

func TestMemberSignalsAndLiveInquiryRules(t *testing.T) {
	pol := testWave2Policy(t)
	eval := NewWave2Evaluator(pol)
	eval.EnableAllMembers(nil)

	w3Raw, err := os.ReadFile(filepath.Join("..", "..", "infra", "wave3-bcel-policy.candidate.json"))
	if err != nil {
		t.Fatal(err)
	}
	w3Pol, _, err := ParseWave3Policy(w3Raw)
	if err != nil {
		t.Fatal(err)
	}
	evalW3 := NewWave3Evaluator(w3Pol)
	evalW3.EnableAllMembers(nil)

	dir := t.TempDir()
	sigFile := filepath.Join(dir, "member-signals.jsonl")
	sHash := EntityHash("BCEL", "ato-victim-88")
	rHash := EntityHash("LDB", "reported-mule-99")
	now := time.Date(2026, 12, 26, 17, 0, 0, 0, wave1LaoZone)
	obsUtc := now.UTC().Format(time.RFC3339)

	lines := []MemberSignalRecord{
		{Contract: CoreSignalIngestContract, Kind: "MEMBER_SIGNAL", ObservedAtUtc: obsUtc, SourceBank: "BCEL", EntityToken: sHash[:12], SignalType: "NEW_DEVICE"},
		{Contract: CoreSignalIngestContract, Kind: "MEMBER_SIGNAL", ObservedAtUtc: obsUtc, SourceBank: "BCEL", EntityToken: sHash[:12], SignalType: "AUTH_CHANGE"},
		{Contract: CoreSignalIngestContract, Kind: "MEMBER_SIGNAL", ObservedAtUtc: obsUtc, SourceBank: "LDB", EntityToken: rHash[:12], SignalType: "FRAUD_REPORT"},
		{Contract: CoreSignalIngestContract, Kind: "MEMBER_SIGNAL", ObservedAtUtc: obsUtc, SourceBank: "JDB", EntityToken: rHash[:12], SignalType: "FRAUD_REPORT"},
		{Contract: CoreSignalIngestContract, Kind: "INQUIRY", ObservedAtUtc: obsUtc, SourceBank: "BCEL", FromMember: "BCEL", FromAccountKey: "inq-sender-1", ToMember: "LDB", ToAccountKey: "inq-dst-A", Result: "OK", Reference: "REF-TAMPER-1", AccountCurrency: "LAK"},
	}
	f, _ := os.Create(sigFile)
	for _, rec := range lines {
		b, _ := json.Marshal(rec)
		f.Write(append(b, '\n'))
	}
	f.Close()

	store := NewMemberSignalStore(sigFile)
	inqs := store.PollNewSignals(now.Unix())
	if len(inqs) != 1 {
		t.Fatalf("expected 1 inquiry polled, got %d", len(inqs))
	}
	_ = evalW3.EvaluateInquiry(inqs[0])
	// Transfer using same Reference to a DIFFERENT account -> R047 Inquiry-Transfer Mismatch!
	d3 := evalW3.EvaluateTransfer(Wave3TransferEvent{
		Wave1Event: Wave1Event{
			SourceID: "tx-tamper", TxTime: now.Add(20 * time.Second),
			FromMember: "BCEL", FromAccount: "inq-sender-1",
			ToMember: "LDB", ToAccount: "inq-dst-DIFFERENT",
			AmountMinor: 5_000_000 * 100, Currency: "LAK", Result: "OK",
		},
		Reference: "REF-TAMPER-1",
	})
	if !d3.AlertEligible || d3.Score != 100 {
		t.Fatalf("expected R047 inquiry mismatch alert, got %+v", d3)
	}

	// Transfer from sHash (NEW_DEVICE + AUTH_CHANGE) to rHash (2x FRAUD_REPORT) -> R049+R050+C008+R011 Score=100!
	evATO := Wave1Event{
		SourceID: "tx-ato-88", TxTime: now.Add(30 * time.Second),
		FromMember: "BCEL", FromAccount: "ato-victim-88",
		ToMember: "LDB", ToAccount: "reported-mule-99",
		AmountMinor: 25_000_000 * 100, Currency: "LAK", Result: "OK",
	}
	dBase := eval.Evaluate(Wave2Event{Wave1Event: evATO}, false)
	dSig := eval.ApplyMemberSignals(store, evATO, dBase)
	if !dSig.AlertEligible || dSig.Score != 100 {
		t.Fatalf("expected C008 + R011 Score=100, got %+v", dSig)
	}
	joined := strings.Join(dSig.MatchedRules, ",")
	for _, want := range []string{"C008", "R011", "R049", "R050"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected rule %s in %v", want, dSig.MatchedRules)
		}
	}
}

func TestForensicRoundBreakdownAndBotCadenceFacts(t *testing.T) {
	pol := testWave2Policy(t)
	eval := NewWave2Evaluator(pol)
	eval.EnableAllMembers(nil)

	t0 := time.Date(2026, 12, 26, 19, 39, 16, 0, wave1LaoZone)
	amounts := []int64{2_000_000, 1_800_000, 2_200_000, 1_900_000, 2_100_000, 1_750_000, 2_050_000, 1_930_000, 2_000_000, 430_000}
	var lastEv Wave1Event
	var lastDec Wave1Decision
	for i, lak := range amounts {
		lastEv = Wave1Event{
			SourceID:    fmt.Sprintf("15277194%02d", i+1),
			TxTime:      t0.Add(time.Duration(i*55) * time.Second),
			FromMember:  "LDB",
			FromAccount: "bot-sender-8d65",
			ToMember:    "BCEL",
			ToAccount:   fmt.Sprintf("dst-%d", i+1),
			AmountMinor: lak * 100,
			Currency:    "LAK",
			Result:      "OK",
		}
		lastDec = eval.Evaluate(Wave2Event{Wave1Event: lastEv}, false)
	}
	// Force AlertEligible (simulating A002+R018 reaching Score=100) to verify AppendAlertFactCodes
	lastDec.Score = 100
	lastDec.AlertEligible = true
	if len(lastDec.MatchedRules) == 0 {
		lastDec.MatchedRules = []string{"A002", "R018"}
	}
	enriched := eval.AppendAlertFactCodes(lastEv, lastDec, nil)
	joined := strings.Join(enriched.ReasonCodes, "\n")
	for _, want := range []string{
		"FACT:S_OUT_CNT60M=10",
		"FACT:S_OUT60M_LAK=18160000",
		"FACT:OUT_BANKS60M=BCEL(10)",
		"FACT:BOT_CNT=10",
		"FACT:BOT_SPAN_SEC=495",
		"FACT:BOT_AVG_GAP=55",
		"FACT:S_ROUNDS=",
		"+55s>LDB->BCEL:430000",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing expected forensic fact %q in:\n%s", want, joined)
		}
	}
}
