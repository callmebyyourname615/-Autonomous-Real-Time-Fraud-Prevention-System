package observations

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const ShadowRulesContract = "lmps-shadow-rules-41-v1"

//go:embed shadow_rules.sql
var shadowRulesSQL string

func shadowRulesDigest() string {
	h := sha256.Sum256([]byte(shadowRulesSQL))
	return hex.EncodeToString(h[:])
}

type ShadowRulesStatus struct {
	Contract         string     `json:"shadowRulesContract"`
	SchemaSHA256     string     `json:"schemaSha256"`
	GuardsEnabled    bool       `json:"guardsEnabled"`
	Ready            bool       `json:"ready"`
	PolicyID         *string    `json:"policyId"`
	PolicyVersion    *string    `json:"policyVersion"`
	Wave2SHA256      *string    `json:"wave2Sha256"`
	Wave3SHA256      *string    `json:"wave3Sha256"`
	TotalRules       int        `json:"totalRules"`
	LastObservedAt   *time.Time `json:"lastObservedAt"`
	LastEventID      int64      `json:"lastEventId"`
	EvaluatedTotal   int64      `json:"evaluatedTotal"`
	AlertsTotal      int64      `json:"alertsTotal"`
	SuppressedTotal  int64      `json:"suppressedTotal"`
	OpenAlerts       int64      `json:"openAlerts"`
	HeldOutboxAlerts int64      `json:"heldOutboxAlerts"`
	AlertMode        string     `json:"alertMode"`
	ScoringEnabled   bool       `json:"scoringEnabled"`
	DispatchEnabled  bool       `json:"dispatchEnabled"`
	BlockingEnabled  bool       `json:"blockingEnabled"`
	ProductionReady  bool       `json:"productionReady"`
}

func shadowRulesAdmin(ctx context.Context, pool *pgxpool.Pool, c *Configuration, action string) (string, error) {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return "", failure("SHADOW_RULES_ADMIN_UNAVAILABLE")
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(ctx, "SET LOCAL lock_timeout='2s'; SET LOCAL statement_timeout='30s'"); err != nil {
		return "", failure("SHADOW_RULES_ADMIN_UNAVAILABLE")
	}
	var locked bool
	if tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock(15707000)").Scan(&locked) != nil || !locked {
		return "", failure("SHADOW_RULES_ADMIN_BUSY")
	}
	if err = verifyProcessingBase(ctx, tx, c); err != nil {
		return "", err
	}
	var valid bool
	if tx.QueryRow(ctx, `SELECT (SELECT count(*)=1 AND max(version)=1 AND min(sha256)=$1 FROM fraud_processing.schema_migrations)`,
		processingDigest()).Scan(&valid) != nil || !valid {
		return "", failure("SHADOW_RULES_PROCESSING_BASE_REQUIRED")
	}
	if tx.QueryRow(ctx, "SELECT true FROM fraud_ingest.principals WHERE login=$1 AND configuration=$2 AND enabled FOR SHARE", c.Consumer, c.id).Scan(&valid) != nil || !valid {
		return "", failure("SHADOW_RULES_SCOPE_UNAVAILABLE")
	}
	var exists bool
	if tx.QueryRow(ctx, "SELECT to_regclass('fraud_processing.shadow_rule_migrations') IS NOT NULL").Scan(&exists) != nil {
		return "", failure("SHADOW_RULES_SCHEMA_INSPECTION_FAILED")
	}
	if !exists && action == "migrate-shadow-rules" {
		if _, err = tx.Exec(ctx, shadowRulesSQL); err != nil {
			return "", failure("SHADOW_RULES_MIGRATION_DDL_FAILED")
		}
		if _, err = tx.Exec(ctx, "INSERT INTO fraud_processing.shadow_rule_migrations(version,sha256) VALUES(1,$1)", shadowRulesDigest()); err != nil {
			return "", failure("SHADOW_RULES_MIGRATION_LEDGER_FAILED")
		}
	} else if tx.QueryRow(ctx, "SELECT count(*)=1 AND max(version)=1 AND min(sha256)=$1 FROM fraud_processing.shadow_rule_migrations", shadowRulesDigest()).Scan(&valid) != nil || !valid {
		return "", failure("SHADOW_RULES_MIGRATION_REQUIRED_OR_CHECKSUM_MISMATCH")
	}
	if tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_roles WHERE rolname=$1 AND rolcanlogin
 AND NOT(rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls))
 AND NOT EXISTS(SELECT FROM pg_roles WHERE rolname<>$1 AND pg_has_role($1,oid,'MEMBER'))
 AND NOT has_schema_privilege($1,'fraud_processing','CREATE')
 AND NOT EXISTS(SELECT FROM pg_class r JOIN pg_namespace n ON n.oid=r.relnamespace
  WHERE n.nspname='fraud_processing' AND r.relkind IN ('r','p')
   AND has_table_privilege($1,r.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE'))`, c.Consumer).Scan(&valid) != nil || !valid {
		return "", failure("SHADOW_RULES_RESTRICTED_RUNTIME_REQUIRED")
	}

	var policyID string
	if action == "configure-shadow-rules" {
		w2Path := os.Getenv("LMPS_SHADOW_WAVE2_POLICY_FILE")
		w3Path := os.Getenv("LMPS_SHADOW_WAVE3_POLICY_FILE")
		if w2Path == "" || w3Path == "" {
			return "", failure("SHADOW_RULES_POLICY_FILES_REQUIRED")
		}
		w2Bytes, err := os.ReadFile(w2Path)
		if err != nil {
			return "", failure("SHADOW_RULES_WAVE2_FILE_UNAVAILABLE")
		}
		w3Bytes, err := os.ReadFile(w3Path)
		if err != nil {
			return "", failure("SHADOW_RULES_WAVE3_FILE_UNAVAILABLE")
		}
		w2Pol, w2SHA, err := ParseWave2Policy(w2Bytes)
		if err != nil {
			return "", err
		}
		w3Pol, w3SHA, err := ParseWave3Policy(w3Bytes)
		if err != nil {
			return "", err
		}
		memberSet := make(map[string]bool, len(c.Members))
		for _, m := range c.Members {
			memberSet[m] = true
		}
		for _, m := range append(append([]string{}, w2Pol.Wave1.Members...), w3Pol.Members...) {
			if !memberSet[m] {
				return "", failure("SHADOW_RULES_POLICY_MEMBER_OUT_OF_SCOPE")
			}
		}
		bundleVersion := w2Pol.Wave1.Version + "+" + w3Pol.Version
		if len(bundleVersion) > 64 {
			bundleVersion = bundleVersion[:64]
		}
		if err = tx.QueryRow(ctx, `INSERT INTO fraud_processing.shadow_rule_policies(
 consumer,configuration,version,wave2_sha256,wave3_sha256,wave2_document,wave3_document,total_rules)
 VALUES($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb,41)
 ON CONFLICT(consumer,configuration,wave2_sha256,wave3_sha256) DO NOTHING RETURNING id::text`,
			c.Consumer, c.id, bundleVersion, w2SHA, w3SHA, string(w2Bytes), string(w3Bytes)).Scan(&policyID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				if tx.QueryRow(ctx, `SELECT id::text FROM fraud_processing.shadow_rule_policies
 WHERE consumer=$1 AND configuration=$2 AND wave2_sha256=$3 AND wave3_sha256=$4`,
					c.Consumer, c.id, w2SHA, w3SHA).Scan(&policyID) != nil {
					return "", failure("SHADOW_RULES_POLICY_REGISTRATION_FAILED")
				}
			} else {
				return "", failure("SHADOW_RULES_POLICY_REGISTRATION_FAILED")
			}
		}
		if _, err = tx.Exec(ctx, `INSERT INTO fraud_processing.shadow_rule_bindings(consumer,configuration,policy_id)
 VALUES($1,$2,$3::uuid)
 ON CONFLICT(consumer) DO UPDATE SET configuration=EXCLUDED.configuration,policy_id=EXCLUDED.policy_id,bound_at=clock_timestamp()`,
			c.Consumer, c.id, policyID); err != nil {
			return "", failure("SHADOW_RULES_BINDING_WRITE_FAILED")
		}
		startAt := time.Time{}
		if rawStart := strings.TrimSpace(os.Getenv("LMPS_SHADOW_START_AT")); rawStart != "" {
			parsed, perr := time.Parse(time.RFC3339Nano, rawStart)
			if perr != nil {
				return "", failure("SHADOW_RULES_START_AT_INVALID")
			}
			startAt = parsed.UTC()
		}
		if startAt.IsZero() {
			if _, err = tx.Exec(ctx, `INSERT INTO fraud_processing.shadow_rule_cursors(consumer,configuration,last_observed_at,last_event_id)
 VALUES($1,$2,clock_timestamp(),0) ON CONFLICT(consumer,configuration) DO NOTHING`, c.Consumer, c.id); err != nil {
				return "", failure("SHADOW_RULES_CURSOR_WRITE_FAILED")
			}
		} else {
			if _, err = tx.Exec(ctx, `INSERT INTO fraud_processing.shadow_rule_cursors(consumer,configuration,last_observed_at,last_event_id)
 VALUES($1,$2,$3,0) ON CONFLICT(consumer,configuration) DO NOTHING`, c.Consumer, c.id, startAt); err != nil {
				return "", failure("SHADOW_RULES_CURSOR_WRITE_FAILED")
			}
		}
		login := pgx.Identifier{c.Consumer}.Sanitize()
		if _, err = tx.Exec(ctx, "GRANT USAGE ON SCHEMA fraud_processing TO "+login); err != nil {
			return "", failure("SHADOW_RULES_RUNTIME_GRANT_FAILED")
		}
		for _, sig := range []string{
			"shadow_status(text)",
			"shadow_get_binding(text)",
			"shadow_claim_batch(text,integer)",
			"shadow_commit_batch(text,uuid,timestamptz,bigint,jsonb,integer,integer)",
			"heartbeat_shadow(text,uuid,text,integer,integer)",
			"list_shadow_alerts(text,text,integer)",
			"shadow_recent_observations(text,integer)",
		} {
			if _, err = tx.Exec(ctx, "GRANT EXECUTE ON FUNCTION fraud_processing."+sig+" TO "+login); err != nil {
				return "", failure("SHADOW_RULES_RUNTIME_GRANT_FAILED")
			}
		}
	}

	if tx.QueryRow(ctx, "SELECT expires_at>clock_timestamp() FROM fraud_ingest.configurations WHERE id=$1", c.id).Scan(&valid) != nil || !valid {
		return "", failure("SHADOW_RULES_SCOPE_EXPIRED")
	}
	if tx.Commit(ctx) != nil {
		return "", failure("SHADOW_RULES_ADMIN_COMMIT_UNCERTAIN")
	}
	return policyID, nil
}

func checkShadowRules(ctx context.Context, pool *pgxpool.Pool, c *Configuration) (ShadowRulesStatus, error) {
	var s ShadowRulesStatus
	var raw []byte
	if pool.QueryRow(ctx, "SELECT fraud_processing.shadow_status($1)", c.id).Scan(&raw) != nil || json.Unmarshal(raw, &s) != nil {
		return s, failure("SHADOW_RULES_STATUS_UNAVAILABLE")
	}
	if s.Contract != ShadowRulesContract || s.SchemaSHA256 != shadowRulesDigest() || !s.GuardsEnabled ||
		s.BlockingEnabled || s.DispatchEnabled || s.ScoringEnabled || s.ProductionReady {
		return s, failure("SHADOW_RULES_WITNESS_MISMATCH")
	}
	if !s.Ready {
		return s, failure("SHADOW_RULES_NOT_CONFIGURED")
	}
	return s, nil
}

type shadowBinding struct {
	PolicyID       string          `json:"policyId"`
	Version        string          `json:"version"`
	Wave2SHA256    string          `json:"wave2Sha256"`
	Wave3SHA256    string          `json:"wave3Sha256"`
	Wave2Document  json.RawMessage `json:"wave2Document"`
	Wave3Document  json.RawMessage `json:"wave3Document"`
	LastObservedAt time.Time       `json:"lastObservedAt"`
	LastEventID    int64           `json:"lastEventId"`
}

type shadowAlertPayload struct {
	ObservedAt      time.Time `json:"observedAt"`
	EventID         int64     `json:"eventId"`
	SourceID        int64     `json:"sourceId"`
	SourceTxtime    string    `json:"sourceTxtime"`
	FromMember      string    `json:"fromMember"`
	ToMember        string    `json:"toMember"`
	Currency        string    `json:"currency"`
	AmountMinor     int64     `json:"amountMinor"`
	AlertEntityHash string    `json:"alertEntityHash"`
	MatchedRules    []string  `json:"matchedRules"`
	ReasonCodes     []string  `json:"reasonCodes"`
	EngineWave      string    `json:"engineWave"`
}

const decisionScoreFactPrefix = "FACT:DECISION_SCORE_V1_"

func (alert shadowAlertPayload) withDecisionScore(score int) shadowAlertPayload {
	// Decisions also feed the batch summary, which can reuse their slice capacity.
	alert.ReasonCodes = slices.Clone(alert.ReasonCodes)
	alert.MatchedRules = slices.Clone(alert.MatchedRules)
	if score >= 0 && score <= 100 {
		fact := decisionScoreFactPrefix + alert.EngineWave + "=" + strconv.Itoa(score)
		alert.ReasonCodes = append(alert.ReasonCodes, fact)
	}
	return alert
}

type shadowObsRow struct {
	ObservedAt     time.Time
	EventID        int64
	SourceID       int64
	SourceTxtime   string
	SourceReqtime  string
	SourceResptime string
	FromMember     string
	ToMember       string
	SenderKey      string
	ReceiverKey    string
	AmountText     string
	Currency       string
	SourceResult   string
	SourceQRType   string
	ShouldRevert   bool
	RefHash        string
	HasOrigRef     bool
}

// runShadowRules streams live PostgreSQL observations chronologically through both locked
// Wave 1+2 (33 rules) and Wave 3 (8 rules) evaluators in strict HIGH_RISK_ALERT_ONLY shadow mode.
func runShadowRules(ctx context.Context, pool *pgxpool.Pool, c *Configuration) error {
	if _, err := checkShadowRules(ctx, pool, c); err != nil {
		return err
	}
	var bindRaw []byte
	if pool.QueryRow(ctx, "SELECT fraud_processing.shadow_get_binding($1)", c.id).Scan(&bindRaw) != nil {
		return failure("SHADOW_RULES_BINDING_UNAVAILABLE")
	}
	var b shadowBinding
	if json.Unmarshal(bindRaw, &b) != nil {
		return failure("SHADOW_RULES_BINDING_INVALID")
	}
	provenance := newAlertProvenance(c.id, b)
	graphEvidence := evidenceContext{kind: "OFFPATH_GRAPH", provenance: provenance}
	w2Pol, _, err := ParseWave2Policy(b.Wave2Document)
	if err != nil {
		return err
	}
	w3Pol, _, err := ParseWave3Policy(b.Wave3Document)
	if err != nil {
		return err
	}
	evalW2 := NewWave2Evaluator(w2Pol)
	evalW3 := NewWave3Evaluator(w3Pol)
	sharpDet := NewAdvancedSharpDetector()
	tacticalDet := NewTacticalEnsembleDetector()

	allMembers := strings.ToLower(strings.TrimSpace(os.Getenv("LMPS_SHADOW_ALL_MEMBERS"))) != "false"
	if allMembers {
		evalW2.EnableAllMembers(c.Members)
		evalW3.EnableAllMembers(c.Members)
	}

	freezeAfter := 0
	if raw := strings.TrimSpace(os.Getenv("LMPS_SHADOW_WARMUP_EVENTS")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			freezeAfter = n
		}
	}
	once := os.Getenv("LMPS_SHADOW_ONCE") == "true"
	excludedMembers := parseExcludedMembers()

	baselinePath := strings.TrimSpace(os.Getenv("LMPS_SHADOW_BASELINE_FILE"))
	summaryPath := strings.TrimSpace(os.Getenv("LMPS_SHADOW_SUMMARY_FILE"))
	feedbackPath := strings.TrimSpace(os.Getenv("LMPS_SHADOW_FEEDBACK_FILE"))
	merchantsPath := strings.TrimSpace(os.Getenv("LMPS_SHADOW_MERCHANTS_FILE"))
	featureDir := strings.TrimSpace(os.Getenv("LMPS_SHADOW_FEATURES_DIR"))
	mlModelPath := strings.TrimSpace(os.Getenv("LMPS_SHADOW_ML_MODEL_FILE"))
	graphModelPath := strings.TrimSpace(os.Getenv("LMPS_SHADOW_GRAPH_RISK_FILE"))
	supModelPath := strings.TrimSpace(os.Getenv("LMPS_SHADOW_SUPERVISED_FILE"))
	signalsPath := strings.TrimSpace(os.Getenv("LMPS_SHADOW_SIGNALS_FILE"))
	signalStore := NewMemberSignalStore(signalsPath)
	redisState := NewRedisHotStateFromEnv()
	if redisState != nil {
		if redisState.Ping() {
			log.Printf("core redis hot-state connected: addr=%s", redisState.addr)
		}
		defer redisState.Close()
	}
	featWriter := NewFeatureSnapshotWriter(featureDir)
	var liveFeatureSnaps int64 = 0

	baselineSource := "LIVE_ONLINE_CONTINUOUS"
	var seedTransfers int64
	var lastBaselineMtime time.Time
	var lastSavedTrained int64
	if baselinePath != "" {
		if info, serr := os.Stat(baselinePath); serr == nil {
			if snap, lerr := evalW2.LoadBaselineSnapshot(baselinePath); lerr == nil {
				baselineSource = "HYBRID_21D_PLUS_LIVE"
				seedTransfers = snap.TrainedTransfers
				lastSavedTrained = snap.TrainedTransfers
				lastBaselineMtime = info.ModTime()
				log.Printf("core baseline loaded: source=%s trained=%d senders=%d receivers=%d",
					snap.Source, snap.TrainedTransfers, len(snap.SenderMedians), len(snap.RecvMedians))
			}
		}
	}

	var ol *onlineLearner
	if freezeAfter == 0 {
		ol = evalW2.EnableOnlineLearning(seedTransfers)
	}

	var feedbackState *CoreFeedbackState
	var lastFeedbackMtime time.Time
	reloadFeedback := func() {
		if feedbackPath == "" {
			return
		}
		info, serr := os.Stat(feedbackPath)
		if serr != nil || !info.ModTime().After(lastFeedbackMtime) {
			return
		}
		if fb, lerr := LoadCoreFeedback(feedbackPath); lerr == nil {
			feedbackState = fb
			lastFeedbackMtime = info.ModTime()
			log.Printf("core feedback reloaded: watchlist=%d restricted=%d allowlist=%d",
				fb.watchlistCount, fb.restrictedCount, fb.allowlistCount)
		}
	}
	reloadFeedback()

	modelDigests := map[string]string{}
	var mlModel *CoreIForestModel
	var lastMLMtime time.Time
	reloadMLModel := func() {
		if mlModelPath == "" {
			return
		}
		info, serr := os.Stat(mlModelPath)
		if serr != nil || !info.ModTime().After(lastMLMtime) {
			return
		}
		if m, lerr := LoadIForestModel(mlModelPath); lerr == nil {
			mlModel = m
			modelDigests["iforest"] = coreModelDigest(m)
			lastMLMtime = info.ModTime()
			log.Printf("core AI model hot-reloaded: version=%s trees=%d rows=%d corridors=%d",
				m.ModelVersion, m.NumTrees, m.TrainingRows, len(m.CorridorStats))
		}
	}
	reloadMLModel()

	var graphRisk *CoreGraphRiskModel
	var lastGraphMtime time.Time
	reloadGraphRisk := func() {
		if graphModelPath == "" {
			return
		}
		info, serr := os.Stat(graphModelPath)
		if serr != nil || !info.ModTime().After(lastGraphMtime) {
			return
		}
		if g, lerr := LoadGraphRiskModel(graphModelPath); lerr == nil {
			graphRisk = g
			modelDigests["graph"] = coreModelDigest(g)
			lastGraphMtime = info.ModTime()
			log.Printf("core graph risk hot-reloaded: edges=%d seeds=%d risky_nodes=%d",
				g.EdgesIndexed, g.SeedCount, len(g.RiskyNodes))
		}
	}
	reloadGraphRisk()

	var supModel *CoreSupervisedModel
	var lastSupMtime time.Time
	reloadSupModel := func() {
		if supModelPath == "" {
			return
		}
		info, serr := os.Stat(supModelPath)
		if serr != nil || !info.ModTime().After(lastSupMtime) {
			return
		}
		if sm, lerr := LoadSupervisedModel(supModelPath); lerr == nil && sm.Promoted {
			supModel = sm
			modelDigests["supervised"] = coreModelDigest(sm)
			lastSupMtime = info.ModTime()
			log.Printf("core supervised model hot-reloaded: version=%s auc=%.4f fp=%.4f pos=%d",
				sm.ModelVersion, sm.ValidationAUC, sm.NormalFPRate, sm.PositiveRows)
		}
	}
	reloadSupModel()

	baselineCheckpointSafe := true
	checkpointBaseline := func() {
		if !baselineCheckpointSafe {
			log.Printf("core baseline retained: code=CORE_UNCOMMITTED_BATCH_CHECKPOINT_SKIPPED")
			return
		}
		if ol == nil {
			return
		}
		if baselinePath != "" && ol.trainedCount > lastSavedTrained {
			if _, serr := evalW2.SaveBaselineSnapshot(baselinePath, baselineSource, ol.trainedCount); serr == nil {
				lastSavedTrained = ol.trainedCount
				if info, sterr := os.Stat(baselinePath); sterr == nil {
					lastBaselineMtime = info.ModTime()
				}
			} else {
				log.Printf("core baseline checkpoint degraded: code=CORE_BASELINE_SAVE_FAILED")
			}
		}
		if summaryPath != "" {
			sum := evalW2.BuildTrainingSummary(baselineSource, ol.trainedCount, allMembers, feedbackState)
			if merchantsPath != "" {
				mRep := evalW2.DiscoverMerchantCandidates(evalW2.fpV2)
				_ = saveMerchantCandidates(merchantsPath, mRep)
				sum.MerchantCandidates = mRep.Count
			}
			sum.FeatureSnapshots = liveFeatureSnaps
			_ = saveTrainingSummary(summaryPath, sum)
		}
	}
	if summaryPath != "" && ol != nil {
		sum := evalW2.BuildTrainingSummary(baselineSource, ol.trainedCount, allMembers, feedbackState)
		if merchantsPath != "" {
			mRep := evalW2.DiscoverMerchantCandidates(evalW2.fpV2)
			_ = saveMerchantCandidates(merchantsPath, mRep)
			sum.MerchantCandidates = mRep.Count
		}
		sum.FeatureSnapshots = liveFeatureSnaps
		_ = saveTrainingSummary(summaryPath, sum)
	}

	instance, err := leaseToken()
	if err != nil {
		return err
	}
	defer func() {
		checkpointBaseline()
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_, _ = pool.Exec(cleanup, "SELECT fraud_processing.heartbeat_shadow($1,$2::uuid,'STOPPED',0,0)", c.id, instance)
	}()

	decisionPath := strings.TrimSpace(os.Getenv("LMPS_SHADOW_DECISION_FILE"))
	if decisionPath == "" && baselinePath != "" {
		decisionPath = filepath.Join(filepath.Dir(baselinePath), "core-decision-latest.json")
	}
	var eventWatermark, windowStarted time.Time
	if recovered, err := recoverCoreDecisions(decisionPath, c.id, b.LastObservedAt, b.LastEventID); err != nil {
		return err
	} else if recovered != nil {
		eventWatermark = recovered.Watermark
	}
	inquiryPendingPath := ""
	if signalsPath != "" {
		inquiryPendingPath = signalsPath + "." + c.id + ".pending-alerts.json"
	}
	var pendingInquiries []shadowAlertPayload
	if inquiryPendingPath != "" {
		pendingInquiries, err = loadPendingInquiries(inquiryPendingPath, c.id)
		if err != nil {
			return err
		}
	}
	var seenCount int
	var lastDayLao string
	var lastEpoch int64
	lastReloadCheck := time.Now()
	lastCheckpointAt := time.Now()
	delay := time.Second

	for ctx.Err() == nil {
		if !c.ExpiresAt.After(time.Now()) {
			return failure("SHADOW_RULES_SCOPE_EXPIRED")
		}
		if time.Since(lastReloadCheck) >= 60*time.Second {
			lastReloadCheck = time.Now()
			reloadFeedback()
			reloadMLModel()
			reloadGraphRisk()
			reloadSupModel()
			if baselinePath != "" {
				if info, serr := os.Stat(baselinePath); serr == nil && info.ModTime().After(lastBaselineMtime) {
					if snap, lerr := evalW2.LoadBaselineSnapshot(baselinePath); lerr == nil {
						baselineSource = "HYBRID_21D_PLUS_LIVE"
						lastBaselineMtime = info.ModTime()
						lastSavedTrained = snap.TrainedTransfers
						if ol != nil {
							ol.trainedCount = snap.TrainedTransfers
						}
						log.Printf("core baseline hot-reloaded: source=%s trained=%d senders=%d receivers=%d",
							snap.Source, snap.TrainedTransfers, len(snap.SenderMedians), len(snap.RecvMedians))
						if summaryPath != "" {
							_ = saveTrainingSummary(summaryPath, evalW2.BuildTrainingSummary(baselineSource, snap.TrainedTransfers, allMembers, feedbackState))
						}
					}
				}
			}
		}
		if time.Since(lastCheckpointAt) >= 10*time.Minute {
			lastCheckpointAt = time.Now()
			checkpointBaseline()
		}
		// Persist independent inquiry alerts before attempting their idempotent commit.
		if signalStore != nil && len(pendingInquiries) < 500 {
			firstNew := len(pendingInquiries)
			for _, inq := range signalStore.PollNewSignals(time.Now().Unix()) {
				decision := evalW3.EvaluateInquiry(inq)
				if decision.AlertEligible {
					inquiryEvidence := evidenceContext{kind: "INQUIRY", provenance: provenance, signalsReadable: signalStore.readable}
					alert := inquiryAlert(inq, decision).withDecisionEvidence(inquiryEvidence)
					pendingInquiries = append(pendingInquiries, alert)
				}
			}
			if len(pendingInquiries) > 0 {
				if err := saveNewPendingInquiries(inquiryPendingPath, c.id, pendingInquiries, firstNew); err != nil {
					return err
				}
			}
		}
		inquiryDegraded := false
		if len(pendingInquiries) > 0 {
			inquiryCtx, stop := context.WithTimeout(ctx, 15*time.Second)
			err := flushPendingInquiries(inquiryCtx, pool, c, b.PolicyID, inquiryPendingPath, &pendingInquiries)
			stop()
			if err != nil {
				inquiryDegraded = true
				log.Printf("inquiry delivery pending: code=%s", err.Error())
			}
		}
		runtimeState := "READY"
		if inquiryDegraded {
			runtimeState = "DEGRADED"
		}
		batchCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		rows, err := pool.Query(batchCtx, "SELECT * FROM fraud_processing.shadow_claim_batch($1,200)", c.id)
		if err != nil {
			cancel()
			_, _ = pool.Exec(ctx, "SELECT fraud_processing.heartbeat_shadow($1,$2::uuid,'DEGRADED',0,0)", c.id, instance)
			if once {
				return failure("SHADOW_RULES_CLAIM_UNAVAILABLE")
			}
			log.Printf("shadow rules degraded: code=SHADOW_RULES_CLAIM_UNAVAILABLE")
			time.Sleep(delay)
			continue
		}
		var batch []shadowObsRow
		for rows.Next() {
			var r shadowObsRow
			if scanErr := rows.Scan(
				&r.ObservedAt, &r.EventID, &r.SourceID,
				&r.SourceTxtime, &r.SourceReqtime, &r.SourceResptime,
				&r.FromMember, &r.ToMember, &r.SenderKey, &r.ReceiverKey,
				&r.AmountText, &r.Currency, &r.SourceResult,
				&r.SourceQRType, &r.ShouldRevert, &r.RefHash, &r.HasOrigRef,
			); scanErr != nil {
				rows.Close()
				cancel()
				return failure("SHADOW_RULES_ROW_SCAN_FAILED")
			}
			batch = append(batch, r)
		}
		rowsErr := rows.Err()
		rows.Close()
		if rowsErr != nil {
			cancel()
			return failure("SHADOW_RULES_ROW_READ_FAILED")
		}

		if len(batch) == 0 {
			_, _ = pool.Exec(batchCtx, "SELECT fraud_processing.heartbeat_shadow($1,$2::uuid,$3,0,0)", c.id, instance, runtimeState)
			cancel()
			if once {
				if inquiryDegraded {
					return failure("INQUIRY_ALERT_DELIVERY_PENDING")
				}
				// Finalize any pending off-path daily graph groups in one-shot mode.
				if lastEpoch > 0 {
					_ = evalW3.EvaluateDailyOffPathGraph(lastEpoch)
				}
				return nil
			}
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
			case <-timer.C:
			}
			continue
		}

		baselineCheckpointSafe = false
		var alerts []shadowAlertPayload
		var batchFeats []FeatureSnapshotRecord
		var pendingCooldowns []struct {
			key, entity    string
			epoch, seconds int64
			score, anomaly int
			rules          []string
		}
		decisions := CoreDecisionBatch{Contract: "lmps-core-decision-batch-v1", Configuration: c.id, FeatureStoreState: "PENDING",
			ModelVersions: map[string]string{}, ModelDigests: map[string]string{}}
		if mlModel != nil {
			decisions.ModelVersions["iforest"] = mlModel.ModelVersion
			decisions.ModelDigests["iforest"] = modelDigests["iforest"]
		}
		if supModel != nil {
			decisions.ModelVersions["supervised"] = supModel.ModelVersion
			decisions.ModelDigests["supervised"] = modelDigests["supervised"]
		}
		if graphRisk != nil {
			decisions.ModelVersions["graph"] = graphRisk.BuiltAtUtc
			decisions.ModelDigests["graph"] = modelDigests["graph"]
		}
		transferEvidence := evidenceContext{
			kind: "TRANSFER", provenance: provenance.withModels(decisions),
			feedbackLoaded:  feedbackState != nil && feedbackState.Loaded,
			signalsReadable: signalStore != nil && signalStore.readable,
			graphReady:      graphRisk != nil && (graphRisk.SeedCount > 0 || len(graphRisk.RiskyNodes) > 0),
			graphHasNodes:   graphRisk != nil && len(graphRisk.RiskyNodes) > 0,
		}
		suppressed := 0
		lastObs := batch[len(batch)-1]
		eventTimes := make(map[int64]time.Time, len(batch))
		for _, row := range batch {
			at, _ := parseLaoWallTime(row.SourceTxtime)
			eventTimes[row.EventID] = at
		}
		sort.SliceStable(batch, func(i, j int) bool {
			a, b := eventTimes[batch[i].EventID], eventTimes[batch[j].EventID]
			if !a.Equal(b) {
				return a.Before(b)
			}
			if !batch[i].ObservedAt.Equal(batch[j].ObservedAt) {
				return batch[i].ObservedAt.Before(batch[j].ObservedAt)
			}
			return batch[i].EventID < batch[j].EventID
		})

		for _, r := range batch {
			record := CoreDecisionRecord{SourceID: r.SourceID, EventID: r.EventID,
				TransactionAt: r.SourceTxtime, FromMember: r.FromMember, ToMember: r.ToMember}
			txTime, ok := parseLaoWallTime(r.SourceTxtime)
			amtMinor, amountOK := ParseExactMinor(r.AmountText)
			if !ok || !amountOK {
				record.State = "INVALID_INPUT"
				decisions.InvalidRows++
				decisions.Records = append(decisions.Records, record)
				continue
			}
			if excludedMembers[strings.ToUpper(strings.TrimSpace(r.FromMember))] ||
				excludedMembers[strings.ToUpper(strings.TrimSpace(r.ToMember))] ||
				strings.EqualFold(strings.TrimSpace(r.FromMember), strings.TrimSpace(r.ToMember)) {
				record.State = "OUT_OF_SCOPE"
				decisions.Records = append(decisions.Records, record)
				continue
			}

			if !eventWatermark.IsZero() && txTime.Before(eventWatermark) {
				record.State = "DEFERRED_LATE_EVENT"
				record.ReasonCodes = []string{"EVENT_TIME_REGRESSION_REQUIRES_REPLAY"}
				if err := appendDeferredCoreDecision(decisionPath, record); err != nil {
					cancel()
					return err
				}
				decisions.DeferredLateRows++
				decisions.Records = append(decisions.Records, record)
				continue
			}
			reqTime, _ := parseLaoWallTime(r.SourceReqtime)
			respTime, _ := parseLaoWallTime(r.SourceResptime)
			txDay := txTime.In(wave1LaoZone).Format("2006-01-02")

			if lastDayLao != "" && txDay > lastDayLao && lastEpoch > 0 {
				for _, gDec := range evalW3.EvaluateDailyOffPathGraph(lastEpoch) {
					if gDec.CooldownSuppressed {
						suppressed++
					}
					if gDec.AlertEligible {
						alerts = append(alerts, shadowAlertPayload{
							ObservedAt:      r.ObservedAt,
							EventID:         r.EventID,
							SourceID:        r.SourceID,
							SourceTxtime:    r.SourceTxtime,
							FromMember:      r.FromMember,
							ToMember:        r.ToMember,
							Currency:        "LAK",
							AmountMinor:     0,
							AlertEntityHash: gDec.AlertEntityHash,
							MatchedRules:    gDec.MatchedRules,
							ReasonCodes:     gDec.ReasonCodes,
							EngineWave:      "OFFPATH_GRAPH",
						}.withDecisionScore(gDec.Score).withDecisionEvidence(graphEvidence))
					}
				}
				evalW2.Prune(lastEpoch - 3600)
				evalW3.Prune(lastEpoch - 3600)
				sharpDet.Prune(lastEpoch - 3600)
				tacticalDet.Prune(lastEpoch - 3600)
			}
			lastDayLao = txDay
			lastEpoch = txTime.Unix()
			eventWatermark = txTime

			if freezeAfter > 0 && seenCount >= freezeAfter && !evalW2.w1.baselineFrozen {
				evalW2.FreezeBaseline()
			}
			recordBaseline := freezeAfter > 0 && !evalW2.w1.baselineFrozen
			seenCount++

			w1Ev := Wave1Event{
				SourceID:     strconv.FormatInt(r.SourceID, 10),
				TxTime:       txTime,
				RequestTime:  r.SourceReqtime,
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

			if windowStarted.IsZero() {
				windowStarted = txTime
			}
			record.WindowSeconds = int64(txTime.Sub(windowStarted).Seconds())
			wave3Evidence := evidenceContext{
				kind: "TRANSFER", provenance: provenance, window: &record.WindowSeconds,
				signalsReadable: transferEvidence.signalsReadable,
			}
			// Evaluate Wave 1+2 (33 transfer rules) + Portal feedback overlay (R001/R009/R010/C003 + FP allowlist)
			// + Phase 1 Behavioral Fingerprint v2 (24h clock, p95, corridor, Smart Bot Entropy, A001)
			// + Phase 3 Isolation Forest AI (A002) + Phase 4 Multi-Bank Graph Risk Propagation (R008/R043/R045/C004)
			d2 := evalW2.Evaluate(Wave2Event{
				Wave1Event:         w1Ev,
				RequestTimeParsed:  reqTime,
				ResponseTimeParsed: respTime,
			}, recordBaseline)
			d2 = evalW2.ApplyCoreFeedback(feedbackState, w1Ev, d2)
			d2 = evalW2.ApplyMemberSignals(signalStore, w1Ev, d2)
			baseRuleScore := d2.Score
			d2, behav := evalW2.EvaluateBehavioralV2(evalW2.fpV2, w1Ev, d2, r.SourceID, r.SourceTxtime)
			d2, aiScore := evalW2.ApplyIForestOverlay(mlModel, w1Ev, behav.Snapshot, d2)
			if aiScore > behav.Snapshot.AnomalyScore {
				behav.Snapshot.AnomalyScore = aiScore
			}
			d2 = evalW2.ApplyGraphRiskOverlay(graphRisk, w1Ev, d2)
			d2 = evalW2.EvaluateAdvancedSharp(sharpDet, mlModel, w1Ev, behav.Snapshot, d2)
			behav.Snapshot.RuleScore = baseRuleScore
			fusionIForestScore := aiScore
			if mlModel == nil {
				fusionIForestScore = -1
			}
			d2, supScore := evalW2.EvaluateTacticalAndFusion(tacticalDet, supModel, graphRisk, w1Ev, behav.Snapshot, behav.AnomalyScore, fusionIForestScore, d2)
			if supScore > behav.Snapshot.AnomalyScore {
				behav.Snapshot.AnomalyScore = supScore
			}
			d2 = evalW2.AppendAlertFactCodes(w1Ev, d2, graphRisk)
			if d2.AlertEligible && redisState != nil && d2.AlertEntityHash != "" {
				cdSec := int64(evalW2.policy.Wave1.EpisodeCooldownSeconds)
				if redisState.HasActiveCooldown(shadowCooldownKey(d2.AlertEntityHash, d2.MatchedRules), txTime.In(wave1LaoZone).Unix(), cdSec) {
					d2.AlertEligible = false
					d2.AlertAction = wave1NoAlertAction
					d2.CooldownSuppressed = true
					d2.SuppressionReason = "EPISODE_COOLDOWN"
				} else {
					pendingCooldowns = append(pendingCooldowns, struct {
						key, entity    string
						epoch, seconds int64
						score, anomaly int
						rules          []string
					}{shadowCooldownKey(d2.AlertEntityHash, d2.MatchedRules), d2.AlertEntityHash,
						txTime.Unix(), cdSec, d2.Score, behav.Snapshot.AnomalyScore, d2.MatchedRules})
				}
			} else if redisState != nil && (d2.Score >= 50 || behav.Snapshot.AnomalyScore >= 65) && behav.Snapshot.SenderPrefix12 != "" {
				redisState.SetEntityRisk(behav.Snapshot.SenderPrefix12, d2.Score, behav.Snapshot.AnomalyScore, d2.MatchedRules)
			}
			if d2.CooldownSuppressed {
				suppressed++
			}
			if d2.AlertEligible {
				wave2Evidence := transferEvidence.withBaselines(evalW2, w1Ev)
				wave2Evidence.window = &record.WindowSeconds
				alerts = append(alerts, shadowAlertPayload{
					ObservedAt:      r.ObservedAt,
					EventID:         r.EventID,
					SourceID:        r.SourceID,
					SourceTxtime:    r.SourceTxtime,
					FromMember:      r.FromMember,
					ToMember:        r.ToMember,
					Currency:        r.Currency,
					AmountMinor:     amtMinor,
					AlertEntityHash: d2.AlertEntityHash,
					MatchedRules:    d2.MatchedRules,
					ReasonCodes:     d2.ReasonCodes,
					EngineWave:      "WAVE1_2",
				}.withDecisionScore(d2.Score).withDecisionEvidence(wave2Evidence))
			}

			// Update online behavioral baseline strictly AFTER evaluation (zero self-leakage).
			evalW2.LearnOnlineEvent(ol, w1Ev)

			// Evaluate Wave 3 transfer graph & correlation (R041, R042, C006, R044 accumulator, R047)
			origRef := ""
			if r.HasOrigRef {
				origRef = "PRESENT"
			}
			d3 := evalW3.EvaluateTransfer(Wave3TransferEvent{
				Wave1Event:        w1Ev,
				Reference:         r.RefHash,
				OriginalReference: origRef,
			})
			if d3.CooldownSuppressed {
				suppressed++
			}
			if d3.AlertEligible {
				alerts = append(alerts, shadowAlertPayload{
					ObservedAt:      r.ObservedAt,
					EventID:         r.EventID,
					SourceID:        r.SourceID,
					SourceTxtime:    r.SourceTxtime,
					FromMember:      r.FromMember,
					ToMember:        r.ToMember,
					Currency:        r.Currency,
					AmountMinor:     amtMinor,
					AlertEntityHash: d3.AlertEntityHash,
					MatchedRules:    d3.MatchedRules,
					ReasonCodes:     d3.ReasonCodes,
					EngineWave:      "WAVE3",
				}.withDecisionScore(d3.Score).withDecisionEvidence(wave3Evidence))
			}

			record.Score = d2.Score
			if d3.Score > record.Score {
				record.Score = d3.Score
			}
			record.MatchedRules = uniqueCoreStrings(append(d2.MatchedRules, d3.MatchedRules...))
			record.ReasonCodes = uniqueCoreStrings(append(d2.ReasonCodes, d3.ReasonCodes...))
			record.State = "NO_ALERT"
			decisions.ScoredRows++
			if d2.AlertEligible || d3.AlertEligible {
				record.State = "ALERT"
				decisions.AlertedRows++
			} else if d2.CooldownSuppressed || d3.CooldownSuppressed {
				record.State = "SUPPRESSED_DUPLICATE"
				if d2.SuppressionReason == "GOVERNED_ALLOWLIST" {
					record.State = "SUPPRESSED_GOVERNED_EXCEPTION"
				}
				decisions.SuppressedRows++
			}
			behav.Snapshot.PopulationSample = r.SourceID%100 == 0
			behav.Snapshot.AlertEligible = 0
			behav.Snapshot.RuleScore = record.Score
			behav.Snapshot.MatchedRules = record.MatchedRules
			if record.State == "ALERT" {
				behav.Snapshot.AlertEligible = 1
			}
			if featWriter != nil {
				switch {
				case record.State == "ALERT":
					behav.Snapshot.SampleReason = "ALERT"
				case record.Score >= 50 || behav.AnomalyScore >= 60:
					behav.Snapshot.SampleReason = "ELEVATED"
				case behav.Snapshot.PopulationSample:
					behav.Snapshot.SampleReason = "NORMAL_1PCT"
				}
				if behav.Snapshot.SampleReason != "" {
					batchFeats = append(batchFeats, behav.Snapshot)
				}
			}

			record.Sources = map[string]string{"rules": "AVAILABLE", "behavior": "AVAILABLE",
				"feedback": "UNAVAILABLE", "signals": "UNAVAILABLE",
				"iforest": "UNAVAILABLE", "supervised": "UNAVAILABLE", "graph": "UNAVAILABLE"}
			if feedbackState != nil && feedbackState.Loaded {
				record.Sources["feedback"] = "LOADED"
			}
			if signalStore != nil && signalStore.readable {
				record.Sources["signals"] = "AVAILABLE"
			}
			if mlModel != nil {
				record.Sources["iforest"] = "LOADED"
			}
			if supModel != nil && supModel.Promoted {
				record.Sources["supervised"] = "LOADED_UNVERIFIED"
			}
			if graphRisk != nil && (graphRisk.SeedCount > 0 || len(graphRisk.RiskyNodes) > 0) {
				record.Sources["graph"] = "LOADED"
			}
			record.ComponentScore = map[string]int{"baseRules": baseRuleScore, "behavior": behav.AnomalyScore,
				"iforest": aiScore, "supervised": supScore}
			receiverHash := EntityHash(w1Ev.ToMember, w1Ev.ToAccount)
			if _, exists := evalW2.frozenRecvMedians[receiverHash]; exists {
				record.Sources["receiverBaseline"] = "AVAILABLE"
			}
			record.Rules = coreRuleCoverage(record.MatchedRules, record.Sources, behav.Snapshot, strings.ToUpper(r.Currency), record.WindowSeconds)
			decisions.Records = append(decisions.Records, record)

		}

		// In one-shot mode, also flush daily R044 graph alerts into this commit if this is the final partial batch.
		if once && len(batch) < 200 && lastEpoch > 0 {
			for _, gDec := range evalW3.EvaluateDailyOffPathGraph(lastEpoch) {
				if gDec.CooldownSuppressed {
					suppressed++
				}
				if gDec.AlertEligible {
					alerts = append(alerts, shadowAlertPayload{
						ObservedAt:      lastObs.ObservedAt,
						EventID:         lastObs.EventID,
						SourceID:        lastObs.SourceID,
						SourceTxtime:    lastObs.SourceTxtime,
						FromMember:      lastObs.FromMember,
						ToMember:        lastObs.ToMember,
						Currency:        "LAK",
						AmountMinor:     0,
						AlertEntityHash: gDec.AlertEntityHash,
						MatchedRules:    gDec.MatchedRules,
						ReasonCodes:     gDec.ReasonCodes,
						EngineWave:      "OFFPATH_GRAPH",
					}.withDecisionScore(gDec.Score).withDecisionEvidence(graphEvidence))
				}
			}
		}

		alerts = mergeCoreAlerts(alerts)
		decisions.Watermark = eventWatermark
		decisions.LastObservedAt, decisions.LastEventID = lastObs.ObservedAt, lastObs.EventID
		if err := decisions.stageFile(decisionPath); err != nil {
			cancel()
			return err
		}
		alertsJSON := "[]"
		if len(alerts) > 0 {
			raw, merr := json.Marshal(alerts)
			if merr != nil {
				cancel()
				return failure("SHADOW_RULES_ALERT_ENCODE_FAILED")
			}
			alertsJSON = string(raw)
		}
		var commitRaw []byte
		err = pool.QueryRow(batchCtx,
			"SELECT fraud_processing.shadow_commit_batch($1,$2::uuid,$3,$4,$5::jsonb,$6,$7)",
			c.id, b.PolicyID, lastObs.ObservedAt, lastObs.EventID, alertsJSON, len(batch), suppressed,
		).Scan(&commitRaw)
		if err != nil {
			cancel()
			return failure("SHADOW_RULES_COMMIT_FAILED")
		}
		baselineCheckpointSafe = true
		_, _ = pool.Exec(batchCtx, "SELECT fraud_processing.heartbeat_shadow($1,$2::uuid,$3,$4,$5)",
			c.id, instance, runtimeState, len(batch), len(alerts))
		cancel()

		// Redis may suppress only alerts whose database transaction committed.
		for _, pending := range pendingCooldowns {
			redisState.RecordCooldown(pending.key, pending.epoch, pending.seconds)
			redisState.SetEntityRisk(pending.entity, pending.score, pending.anomaly, pending.rules)
		}
		featureWriteFailed := false
		decisions.FeatureStoreState = "NOT_SAMPLED"
		if featWriter == nil {
			decisions.FeatureStoreState = "DISABLED"
		} else if len(batchFeats) > 0 {
			dayFile := "features-" + time.Now().In(wave1LaoZone).Format("2006-01-02") + ".jsonl"
			if featWriter.AppendBatch(dayFile, batchFeats) == nil {
				liveFeatureSnaps += int64(len(batchFeats))
				decisions.FeatureStoreState = "WRITTEN"
			} else {
				featureWriteFailed = true
				decisions.FeatureStoreState = "FAILED"
				log.Printf("core feature capture degraded: code=CORE_FEATURE_WRITE_FAILED")
				degradedCtx, stop := context.WithTimeout(ctx, 3*time.Second)
				_, _ = pool.Exec(degradedCtx, "SELECT fraud_processing.heartbeat_shadow($1,$2::uuid,'DEGRADED',0,0)", c.id, instance)
				stop()
			}
		}
		if err := decisions.stageFile(decisionPath); err != nil {
			return err
		}
		if err := publishCoreDecisions(decisionPath); err != nil {
			return err
		}

		if once && len(batch) < 200 {
			if featureWriteFailed {
				return failure("CORE_FEATURE_WRITE_FAILED")
			}
			if inquiryDegraded {
				return failure("INQUIRY_ALERT_DELIVERY_PENDING")
			}
			return nil
		}
	}
	return nil
}

func shadowAlertOperation(ctx context.Context, pool *pgxpool.Pool, c *Configuration, action string) (any, error) {
	var data []byte
	if action == "list-shadow-observations" {
		limit := 100
		if rawLim := strings.TrimSpace(os.Getenv("LMPS_SHADOW_OBS_LIMIT")); rawLim != "" {
			if v, err := strconv.Atoi(rawLim); err == nil && v >= 1 && v <= 200 {
				limit = v
			}
		}
		if err := pool.QueryRow(ctx, "SELECT fraud_processing.shadow_recent_observations($1,$2)", c.id, limit).Scan(&data); err != nil {
			return nil, failure("SHADOW_OBSERVATIONS_LIST_UNAVAILABLE")
		}
		var rows []map[string]any
		if json.Unmarshal(data, &rows) != nil {
			return nil, failure("SHADOW_OBSERVATIONS_LIST_INVALID")
		}
		return map[string]any{"observations": rows, "count": len(rows)}, nil
	}
	if action == "list-shadow-alerts" {
		state := strings.TrimSpace(os.Getenv("LMPS_SHADOW_ALERT_STATE"))
		if state == "" {
			state = "OPEN"
		}
		limit := 50
		if rawLim := strings.TrimSpace(os.Getenv("LMPS_SHADOW_ALERT_LIMIT")); rawLim != "" {
			if v, err := strconv.Atoi(rawLim); err == nil && v >= 1 && v <= 200 {
				limit = v
			}
		}
		if err := pool.QueryRow(ctx, "SELECT fraud_processing.list_shadow_alerts($1,$2,$3)", c.id, state, limit).Scan(&data); err != nil {
			return nil, failure("SHADOW_ALERT_LIST_UNAVAILABLE")
		}
		var rows []map[string]any
		if json.Unmarshal(data, &rows) != nil {
			return nil, failure("SHADOW_ALERT_LIST_INVALID")
		}
		return map[string]any{"alerts": rows, "count": len(rows), "state": state}, nil
	}
	id := strings.TrimSpace(os.Getenv("LMPS_SHADOW_ALERT_ID"))
	nextState := strings.TrimSpace(os.Getenv("LMPS_SHADOW_NEXT_STATE"))
	ref := strings.TrimSpace(os.Getenv("LMPS_SHADOW_REVIEW_REF"))
	if !caseUUID.MatchString(id) || (nextState != "ACKNOWLEDGED" && nextState != "RESOLVED" && nextState != "FALSE_POSITIVE") ||
		!validText(ref, 256) {
		return nil, failure("SHADOW_ALERT_REVIEW_INPUT_INVALID")
	}
	if err := pool.QueryRow(ctx, "SELECT fraud_processing.review_shadow_alert($1,$2::uuid,$3,$4)", c.id, id, nextState, ref).Scan(&data); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Message != "" {
			return nil, failure(pgErr.Message)
		}
		return nil, failure("SHADOW_ALERT_REVIEW_FAILED")
	}
	return json.RawMessage(data), nil
}
