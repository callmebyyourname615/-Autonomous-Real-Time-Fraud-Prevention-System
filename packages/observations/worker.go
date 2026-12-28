package observations

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	workTimeout    = 3 * time.Second
	cleanupTimeout = 3 * time.Second
	cycleTimeout   = 20 * time.Second
)

// Only fixed stages and bounded error codes belong in logs; database errors can contain payment data.
func logObservationStage(stage string, started time.Time, err error) {
	elapsed := time.Since(started)
	if elapsed < time.Second && (err == nil || errors.Is(err, pgx.ErrNoRows)) {
		return
	}
	code := "OK"
	var pgErr *pgconn.PgError
	switch {
	case err == nil || errors.Is(err, pgx.ErrNoRows):
	case errors.Is(err, context.DeadlineExceeded):
		code = "CONTEXT_DEADLINE"
	case errors.Is(err, context.Canceled):
		code = "CONTEXT_CANCELED"
	case errors.As(err, &pgErr) && len(pgErr.Code) == 5:
		code = pgErr.Code
		for _, ch := range code {
			if (ch < 'A' || ch > 'Z') && (ch < '0' || ch > '9') {
				code = "UNAVAILABLE"
				break
			}
		}
	default:
		code = "UNAVAILABLE"
	}
	log.Printf("observation database: stage=%s elapsed_ms=%d code=%s", stage, elapsed.Milliseconds(), code)
}

type claimed struct {
	EventID      int64
	SourceID     int64
	TxTime       time.Time
	ObservedAt   time.Time
	Payload      []byte
	SourceDigest string
}

func leaseToken() (string, error) {
	var token [16]byte
	if _, err := rand.Read(token[:]); err != nil {
		return "", failure("OBSERVATION_RANDOM_SOURCE_UNAVAILABLE")
	}
	token[6] = token[6]&0x0f | 0x40
	token[8] = token[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", token[:4], token[4:6], token[6:8], token[8:10], token[10:]), nil
}

func consume(ctx context.Context, pool *pgxpool.Pool, c *Configuration) (bool, bool, error) {
	token, err := leaseToken()
	if err != nil {
		return false, false, err
	}
	var e claimed
	started := time.Now()
	err = pool.QueryRow(ctx, `SELECT event_id,source_id,source_txtime,observed_at,payload,source_digest
  FROM fraud_ingest.claim_observation($1,$2::uuid)`, c.id, token).Scan(&e.EventID, &e.SourceID, &e.TxTime, &e.ObservedAt, &e.Payload, &e.SourceDigest)
	logObservationStage("claim", started, err)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, false, nil
	}
	if err != nil {
		return false, false, failure("OBSERVATION_CLAIM_UNAVAILABLE")
	}
	p, err := DecodeTyped(e.Payload, e.SourceID, e.TxTime, c.Mode == "SYNTHETIC")
	a := AssessIdentifiers(p)
	sender, receiver := []Token{}, []Token{}
	if err == nil && a.SenderKind == "SOURCE_REPRESENTATION" {
		sender, err = c.tokens(*p.FromMember, *p.FromAccount)
	}
	if err == nil && a.ReceiverKind == "SOURCE_REPRESENTATION" {
		receiver, err = c.tokens(*p.ToMember, *p.ToAccount)
	}
	code := "INVALID_SOURCE_OBSERVATION"
	if err == nil {
		s, _ := json.Marshal(sender)
		r, _ := json.Marshal(receiver)
		var accepted bool
		started = time.Now()
		err = pool.QueryRow(ctx, "SELECT fraud_ingest.accept_observation_v2($1,$2,$3::uuid,$4,$5::jsonb,$6::jsonb,$7)",
			c.id, e.EventID, token, e.SourceDigest, string(s), string(r), a.QRStructure).Scan(&accepted)
		logObservationStage("accept", started, err)
		if err == nil {
			if !accepted {
				return false, false, failure("OBSERVATION_LEASE_LOST")
			}
			return true, false, nil
		}
		code = "OBSERVATION_STORAGE_UNAVAILABLE"
	}
	// A commit reply can be lost: retry checks ownership and cannot alter an already ACKed event.
	cleanup, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
	defer cancel()
	var released bool
	started = time.Now()
	err = pool.QueryRow(cleanup, "SELECT fraud_ingest.retry_observation($1,$2,$3::uuid,$4)", c.id, e.EventID, token, code).Scan(&released)
	logObservationStage("retry", started, err)
	if err != nil {
		return false, false, failure("OBSERVATION_RETRY_UNAVAILABLE")
	}
	if !released {
		return false, false, failure("OBSERVATION_COMMIT_OR_LEASE_UNCERTAIN")
	}
	return true, true, nil
}

func run(ctx context.Context, pool *pgxpool.Pool, c *Configuration, action string) error {
	work := consume
	prefix, component := "OBSERVATION", "observation intake"
	interval := time.Second
	heartbeat := func(ctx context.Context, state string, accepted, retried int) error {
		_, err := pool.Exec(ctx, "SELECT fraud_ingest.heartbeat($1,$2,$3,$4)", c.id, state, accepted, retried)
		return err
	}
	if action == "run-evaluation" {
		if _, err := evaluationStatus(ctx, pool, c); err != nil {
			return err
		}
		instance, err := leaseToken()
		if err != nil {
			return err
		}
		work, prefix, component = evaluateOne, "EVALUATION", "volume evaluation"
		interval = 5 * time.Second
		heartbeat = func(ctx context.Context, state string, accepted, retried int) error {
			_, err := pool.Exec(ctx, "SELECT fraud_processing.heartbeat_evaluation($1,$2::uuid,$3,$4,$5)", c.id, instance, state, accepted, retried)
			return err
		}
	} else if action == "run-processing" {
		if _, err := processingStatus(ctx, pool, c); err != nil {
			return err
		}
		instance, err := leaseToken()
		if err != nil {
			return err
		}
		work, prefix, component = processOne, "PROCESSING", "source preparation"
		heartbeat = func(ctx context.Context, state string, accepted, retried int) error {
			_, err := pool.Exec(ctx, "SELECT fraud_processing.heartbeat($1,$2::uuid,$3,$4,$5)", c.id, instance, state, accepted, retried)
			return err
		}
	} else if _, err := status(ctx, pool, c); err != nil {
		return err
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = heartbeat(cleanup, "STOPPED", 0, 0)
	}()
	delay := interval
	for ctx.Err() == nil {
		if !c.ExpiresAt.After(time.Now()) {
			return failure(prefix + "_SCOPE_EXPIRED")
		}
		cycle, cancel := context.WithTimeout(ctx, cycleTimeout)
		deadline, _ := cycle.Deadline()
		accepted, retried := 0, 0
		budgetReached := false
		var cycleErr error
		for n := 0; n < 50 && cycle.Err() == nil; n++ {
			// Leave room for a full item and its independent uncertain-commit cleanup.
			if time.Until(deadline) < workTimeout+cleanupTimeout+time.Second {
				budgetReached = true
				break
			}
			one, stop := context.WithTimeout(cycle, workTimeout)
			found, retry, err := work(one, pool, c)
			stop()
			if err != nil {
				cycleErr = err
				break
			}
			if !found {
				break
			}
			if retry {
				retried++
			} else {
				accepted++
			}
		}
		if cycle.Err() != nil && ctx.Err() == nil && cycleErr == nil {
			cycleErr = failure(prefix + "_CYCLE_DEADLINE")
		}
		cancel()
		if ctx.Err() != nil {
			break
		}
		state := "READY"
		if cycleErr != nil || retried > 0 {
			state = "DEGRADED"
		}
		beat, stop := context.WithTimeout(ctx, 3*time.Second)
		err := heartbeat(beat, state, accepted, retried)
		stop()
		if err != nil {
			cycleErr = failure(prefix + "_SCOPE_OR_HEARTBEAT_UNAVAILABLE")
		}
		if cycleErr != nil {
			log.Printf("%s degraded: code=%s accepted=%d retried=%d", component, cycleErr.Error(), accepted, retried)
			delay *= 2
			if delay > 30*time.Second {
				delay = 30 * time.Second
			}
		} else {
			delay = interval
			if budgetReached {
				log.Printf("%s progress: code=%s_CYCLE_BUDGET_REACHED accepted=%d retried=%d", component, prefix, accepted, retried)
			}
		}
		// Only healthy full intake batches continue; retain delay for subsequent error backoff.
		if action == "run" && cycleErr == nil && retried == 0 && accepted == 50 && !budgetReached {
			continue
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
	return nil
}

func writeFeatureInputReport(configuration string, report *featureInputReport, err error) error {
	out := map[string]any{
		"action": "inspect-core-feature-inputs", "configuration": configuration,
		"readOnly": true, "sourceWrites": false, "blockingEnabled": false, "productionReady": false,
	}
	if err != nil {
		out["code"] = err.Error()
	} else {
		out["code"] = "CHECKS_PASSED"
		out["featureInputs"] = report
	}
	if json.NewEncoder(os.Stdout).Encode(out) != nil {
		return failure("CORE_FEATURE_INPUT_REPORT_WRITE_FAILED")
	}
	return err
}

// Execute is an explicit observation-only mode; it never invokes synthetic payment handlers or dispatch.
func Execute(path, action string) error {
	switch action {
	case "check", "migrate", "configure", "run", "inspect-identifiers", "inspect-mapping", "inspect-current", "inspect-source-readiness", "profile-source-history", "evaluate-sender-frequency", "prepare-sender-policy", "collect-sender-input", "collect-sender-window", "query-core", "query-portal", "migrate-query", "migrate-query-scope", "configure-query",
		"migrate-processing", "configure-processing", "check-processing", "run-processing",
		"migrate-normalization", "configure-normalization", "check-normalization",
		"migrate-activity", "configure-activity", "check-activity", "inspect-activity", "inspect-activity-rules",
		"migrate-evaluation", "configure-evaluation", "recover-evaluation", "check-evaluation", "inspect-evaluations", "run-evaluation", "review-core",
		"migrate-signal-cases", "configure-signal-cases", "check-signal-cases", "list-signal-cases", "inspect-signal-case", "ack-signal-case", "resolve-signal-case",
		"inspect-core-feature-inputs",
		"migrate-shadow-rules", "configure-shadow-rules", "check-shadow-rules", "run-shadow-rules", "train-shadow-baseline", "train-ai-model", "train-graph-risk", "train-quality-check", "list-shadow-alerts", "list-shadow-observations", "review-shadow-alert":
	default:
		return failure("INVALID_OBSERVATION_ACTION")
	}
	if (action == "check" || action == "run" || action == "check-processing" || action == "run-processing" || action == "check-normalization" || action == "check-activity" || action == "inspect-activity" || action == "inspect-activity-rules" || action == "check-evaluation" || action == "inspect-evaluations" || action == "run-evaluation" || action == "check-signal-cases" || action == "check-shadow-rules" || action == "run-shadow-rules") && os.Getenv("LMPS_OBSERVATION_ADMIN_DATABASE_URL") != "" {
		return failure("OBSERVATION_ADMIN_CREDENTIAL_FORBIDDEN_IN_RUNTIME")
	}
	if action == "run-shadow-rules" && (os.Getenv("LMPS_SHADOW_WAVE2_POLICY_FILE") != "" || os.Getenv("LMPS_SHADOW_WAVE3_POLICY_FILE") != "") {
		return failure("SHADOW_RULES_RUNTIME_POLICY_SELECTION_FORBIDDEN")
	}
	if action == "run-evaluation" && os.Getenv("LMPS_OBSERVATION_ACTIVITY_RULES_FILE") != "" {
		return failure("EVALUATION_RUNTIME_POLICY_SELECTION_FORBIDDEN")
	}
	c, err := Load(path)
	if err != nil {
		if action == "inspect-core-feature-inputs" {
			return writeFeatureInputReport("", nil, err)
		}
		return err
	}
	defer c.Clear()
	if action == "inspect-core-feature-inputs" {
		featDir := os.Getenv("LMPS_SHADOW_FEATURES_DIR")
		if featDir == "" {
			featDir = "/home/admin/lmps_portal_state/features"
		}
		report, err := inspectCoreFeatureInputs(featDir)
		return writeFeatureInputReport(c.id, report, err)
	}
	if action == "train-ai-model" {
		featDir := os.Getenv("LMPS_SHADOW_FEATURES_DIR")
		if featDir == "" {
			featDir = "/home/admin/lmps_portal_state/features"
		}
		modelPath := os.Getenv("LMPS_SHADOW_ML_MODEL_FILE")
		if modelPath == "" {
			modelPath = "/home/admin/lmps_portal_state/core-iforest-model-v1.json.gz"
		}
		sumPath := os.Getenv("LMPS_SHADOW_ML_SUMMARY_FILE")
		if sumPath == "" {
			sumPath = "/home/admin/lmps_portal_state/core-ml-summary.json"
		}
		sum, terr := RunTrainAIModel(featDir, modelPath, sumPath)
		rep := map[string]any{
			"action": action, "configuration": c.id, "mlContract": CoreMLSummaryContract,
			"readOnly": true, "sourceWrites": false, "blockingEnabled": false, "productionReady": false,
		}
		if terr != nil {
			rep["code"] = terr.Error()
			_ = json.NewEncoder(os.Stdout).Encode(rep)
			return terr
		}
		rep["code"] = "CHECKS_PASSED"
		rep["ml"] = sum
		return json.NewEncoder(os.Stdout).Encode(rep)
	}
	if action == "train-graph-risk" {
		basePath := os.Getenv("LMPS_SHADOW_BASELINE_FILE")
		if basePath == "" {
			basePath = "/home/admin/lmps_portal_state/shadow-baseline-v1.json.gz"
		}
		fbPath := os.Getenv("LMPS_SHADOW_FEEDBACK_FILE")
		if fbPath == "" {
			fbPath = "/home/admin/lmps_portal_state/core-feedback.json"
		}
		featDir := os.Getenv("LMPS_SHADOW_FEATURES_DIR")
		if featDir == "" {
			featDir = "/home/admin/lmps_portal_state/features"
		}
		outPath := os.Getenv("LMPS_SHADOW_GRAPH_RISK_FILE")
		if outPath == "" {
			outPath = "/home/admin/lmps_portal_state/core-graph-risk-v1.json.gz"
		}
		sumPath := os.Getenv("LMPS_SHADOW_GRAPH_SUMMARY_FILE")
		if sumPath == "" {
			sumPath = "/home/admin/lmps_portal_state/core-graph-summary.json"
		}
		sum, gerr := RunTrainGraphRisk(basePath, fbPath, featDir, outPath, sumPath)
		rep := map[string]any{
			"action": action, "configuration": c.id, "graphContract": CoreGraphSummaryContract,
			"readOnly": true, "sourceWrites": false, "blockingEnabled": false, "productionReady": false,
		}
		if gerr != nil {
			rep["code"] = gerr.Error()
			_ = json.NewEncoder(os.Stdout).Encode(rep)
			return gerr
		}
		rep["code"] = "CHECKS_PASSED"
		rep["graph"] = sum
		return json.NewEncoder(os.Stdout).Encode(rep)
	}
	if action == "train-quality-check" {
		featDir := os.Getenv("LMPS_SHADOW_FEATURES_DIR")
		if featDir == "" {
			featDir = "/home/admin/lmps_portal_state/features"
		}
		fbPath := os.Getenv("LMPS_SHADOW_FEEDBACK_FILE")
		if fbPath == "" {
			fbPath = "/home/admin/lmps_portal_state/core-feedback.json"
		}
		supPath := os.Getenv("LMPS_SHADOW_SUPERVISED_FILE")
		if supPath == "" {
			supPath = "/home/admin/lmps_portal_state/core-supervised-model-v1.json.gz"
		}
		qualPath := os.Getenv("LMPS_SHADOW_QUALITY_FILE")
		if qualPath == "" {
			qualPath = "/home/admin/lmps_portal_state/core-quality-report.json"
		}
		rep, qerr := runQualityAndSupervisedCycle(featDir, fbPath, supPath, qualPath, c.id)
		out := map[string]any{
			"action": action, "configuration": c.id, "qualityContract": CoreQualityContract,
			"readOnly": true, "sourceWrites": false, "blockingEnabled": false, "productionReady": false,
		}
		if qerr != nil {
			out["code"] = qerr.Error()
			_ = json.NewEncoder(os.Stdout).Encode(out)
			return qerr
		}
		out["code"] = "CHECKS_PASSED"
		out["quality"] = rep
		return json.NewEncoder(os.Stdout).Encode(out)
	}
	if action == "prepare-sender-policy" {
		return prepareSenderPolicyFile(c)
	}
	if action == "profile-source-history" {
		return profileSourceFile(c)
	}
	if action == "evaluate-sender-frequency" {
		return senderFrequencyFile(c)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if action == "collect-sender-window" {
		return collectSenderWindowFile(ctx, c)
	}
	if action == "collect-sender-input" {
		return collectSenderFile(ctx, c)
	}
	if action == "query-portal" {
		return executePortalQuery(ctx, c)
	}
	if action == "query-core" {
		return executeCoreQuery(ctx, c)
	}
	if action == "migrate-query" || action == "migrate-query-scope" || action == "configure-query" {
		startup, cancel := context.WithTimeout(ctx, 35*time.Second)
		defer cancel()
		pool, err := openPool(startup, c, true)
		if err != nil {
			return err
		}
		defer pool.Close()
		if action == "migrate-query-scope" {
			err = queryScopeAdmin(startup, pool, c)
		} else {
			err = queryAdmin(startup, pool, c, action == "migrate-query")
		}
		code := "CHECKS_PASSED"
		if err != nil {
			code = err.Error()
		}
		if json.NewEncoder(os.Stdout).Encode(map[string]any{"contract": CoreQueryContract, "configuration": c.id, "code": code, "sourceWrites": false, "scoringEnabled": false, "dispatchEnabled": false, "productionReady": false}) != nil {
			return failure("CORE_QUERY_OUTPUT_UNAVAILABLE")
		}
		return err
	}
	startup, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	admin := action == "migrate" || action == "configure" || action == "inspect-identifiers" || action == "inspect-mapping" || action == "inspect-current" || action == "inspect-source-readiness" || action == "migrate-processing" || action == "configure-processing" || action == "migrate-normalization" || action == "configure-normalization" || action == "migrate-activity" || action == "configure-activity" || action == "migrate-evaluation" || action == "configure-evaluation" || action == "recover-evaluation" || action == "review-core" || action == "migrate-signal-cases" || action == "configure-signal-cases" || action == "list-signal-cases" || action == "inspect-signal-case" || action == "ack-signal-case" || action == "resolve-signal-case" || action == "migrate-shadow-rules" || action == "configure-shadow-rules" || action == "review-shadow-alert" || action == "train-shadow-baseline" || ((action == "list-shadow-alerts" || action == "list-shadow-observations") && os.Getenv("LMPS_OBSERVATION_ADMIN_DATABASE_URL") != "")
	pool, err := openPool(startup, c, admin)
	if err != nil {
		return err
	}
	defer pool.Close()
	report := map[string]any{"mode": c.Mode, "action": action, "configuration": c.id, "identityContract": IdentityContract, "productionReady": false, "scoringEnabled": false}
	switch action {
	case "migrate-shadow-rules", "configure-shadow-rules", "check-shadow-rules", "list-shadow-alerts", "list-shadow-observations", "review-shadow-alert":
		report["shadowRulesContract"], report["sourceWrites"] = ShadowRulesContract, false
		report["dispatchEnabled"], report["blockingEnabled"], report["alertMode"] = false, false, "HIGH_RISK_ALERT_ONLY"
		if action == "migrate-shadow-rules" || action == "configure-shadow-rules" {
			var policyID string
			policyID, err = shadowRulesAdmin(startup, pool, c, action)
			if policyID != "" {
				report["policyId"] = policyID
			}
		} else if action == "check-shadow-rules" {
			var s ShadowRulesStatus
			s, err = checkShadowRules(startup, pool, c)
			report["runtime"], report["readOnly"] = s, true
		} else {
			var result any
			result, err = shadowAlertOperation(startup, pool, c, action)
			if err == nil {
				report["result"] = result
			}
			report["readOnly"] = action == "list-shadow-alerts" || action == "list-shadow-observations"
		}
	case "train-shadow-baseline":
		report["trainingContract"], report["readOnly"], report["sourceWrites"] = CoreTrainingContract, true, false
		report["dispatchEnabled"], report["blockingEnabled"], report["alertMode"] = false, false, "HIGH_RISK_ALERT_ONLY"
		trainCtx, trainCancel := context.WithTimeout(ctx, 60*time.Minute)
		defer trainCancel()
		var summary CoreTrainingSummary
		summary, err = trainShadowBaseline(trainCtx, pool, c)
		if err == nil {
			report["training"] = summary
		}
	case "run-shadow-rules":
		cancel()
		return runShadowRules(ctx, pool, c)
	case "migrate-signal-cases", "configure-signal-cases", "check-signal-cases", "list-signal-cases", "inspect-signal-case", "ack-signal-case", "resolve-signal-case":
		report["signalCasesContract"], report["activitySignalOnly"], report["sourceWrites"] = SignalCasesContract, true, false
		report["dispatchEnabled"], report["accountVerified"], report["coreStatus"], report["score"] = false, false, "BLOCKED", nil
		if action == "migrate-signal-cases" || action == "configure-signal-cases" {
			err = signalCaseAdmin(startup, pool, c, action == "migrate-signal-cases")
		} else if action == "check-signal-cases" {
			var status signalCaseStatus
			status, err = checkSignalCases(startup, pool, c)
			report["runtime"], report["readOnly"] = status, true
		} else {
			var result any
			result, err = signalCaseOperation(startup, pool, c, action)
			if err == nil {
				report["result"] = result
			}
			report["readOnly"] = action == "list-signal-cases" || action == "inspect-signal-case"
		}
	case "review-core":
		var review CoreReview
		review, err = reviewCore(startup, pool, c)
		if err == nil {
			report["review"] = review
		}
		report["reviewContract"] = CoreReviewContract
		report["readOnly"], report["sourceWrites"], report["dispatchEnabled"], report["accountVerified"] = true, false, false, false
		report["coreStatus"], report["score"] = "BLOCKED", nil
	case "migrate-evaluation", "configure-evaluation", "recover-evaluation", "check-evaluation", "inspect-evaluations":
		report["evaluationContract"] = EvaluationContract
		report["activitySignalOnly"] = true
		report["sourceWrites"] = false
		report["dispatchEnabled"] = false
		report["accountVerified"] = false
		report["coreStatus"] = "BLOCKED"
		report["score"] = nil
		if action == "check-evaluation" {
			var status EvaluationStatus
			status, err = evaluationStatus(startup, pool, c)
			report["runtime"] = status
			report["readOnly"] = true
			if err == nil && !status.Ready {
				err = failure("EVALUATION_WORKER_NOT_READY")
			}
		} else if action == "inspect-evaluations" {
			var raw []byte
			var view struct {
				Runtime EvaluationStatus `json:"runtime"`
			}
			if pool.QueryRow(startup, "SELECT fraud_processing.inspect_evaluations($1)", c.id).Scan(&raw) != nil || json.Unmarshal(raw, &view) != nil {
				err = failure("EVALUATION_INSPECTION_UNAVAILABLE")
			} else {
				err = validateEvaluationStatus(view.Runtime)
				if err == nil {
					report["inspection"] = json.RawMessage(raw)
				}
			}
			report["readOnly"] = true
		} else {
			var identifier string
			identifier, err = evaluationAdmin(startup, pool, c, action)
			if identifier != "" {
				report["operationId"] = identifier
			}
		}
	case "inspect-activity-rules":
		var batch ActivityReport
		batch, err = readActivity(startup, pool, c, true)
		if err == nil {
			var rules *ActivityRules
			rules, err = loadActivityRules(os.Getenv("LMPS_OBSERVATION_ACTIVITY_RULES_FILE"), c, batch.SnapshotAt)
			if err == nil {
				var evaluation ActivityRuleEvaluation
				evaluation, err = EvaluateActivityRules(batch, rules)
				if err == nil {
					report["evaluation"] = evaluation
					report["runtime"] = batch.Runtime
				}
			}
		}
		report["activityRulesContract"] = ActivityRulesContract
		report["activitySignalOnly"] = true
		report["declarationOnly"] = true
		report["readOnly"] = true
		report["sourceWrites"] = false
		report["dispatchEnabled"] = false
		report["accountVerified"] = false
		report["coreStatus"] = "BLOCKED"
		report["score"] = nil
	case "migrate-activity", "configure-activity", "check-activity", "inspect-activity":
		report["activityContract"] = ActivityContract
		report["accountVerified"] = false
		report["coreStatus"] = "BLOCKED"
		report["score"] = nil
		report["sourceWrites"] = false
		if action == "check-activity" || action == "inspect-activity" {
			var r ActivityReport
			r, err = readActivity(startup, pool, c, action == "inspect-activity")
			if err == nil {
				report["runtime"] = r.Runtime
				report["windowBasis"] = r.WindowBasis
				if action == "inspect-activity" {
					report["windows"] = r.Windows
				}
				if !r.Runtime.Ready {
					err = failure("ACTIVITY_NOT_READY")
				}
			}
			report["readOnly"] = true
		} else {
			err = activityAdmin(startup, pool, c, action == "configure-activity")
		}
	case "migrate-normalization", "configure-normalization", "check-normalization":
		report["normalizationContract"] = RuntimeNormalizationContract
		report["declarationOnly"] = true
		report["accountVerified"] = false
		report["coreStatus"] = "BLOCKED"
		report["score"] = nil
		report["sourceWrites"] = false
		if action == "check-normalization" {
			var s NormalizationStatus
			s, err = normalizationStatus(startup, pool, c)
			report["runtime"] = s
			if err == nil && !s.Ready {
				err = failure("NORMALIZATION_WORKER_NOT_READY")
			}
		} else {
			var binding string
			binding, err = normalizationAdmin(startup, pool, c, action == "configure-normalization")
			if binding != "" {
				report["normalizationBinding"] = binding
			}
		}
	case "migrate-processing", "configure-processing":
		err = processingAdmin(startup, pool, c, action == "configure-processing")
		report["processingContract"] = ProcessingContract
		report["coverage"] = "NEW_TYPED_RECEIPTS_ONLY"
		report["sourceWrites"] = false
		report["coreStatus"] = "BLOCKED"
		report["score"] = nil
	case "check-processing":
		var s ProcessingStatus
		s, err = processingStatus(startup, pool, c)
		report["runtime"] = s
		report["processingContract"] = ProcessingContract
		report["coreStatus"] = "BLOCKED"
		report["score"] = nil
		report["sourceWrites"] = false
		if err == nil && !s.Ready {
			err = failure("PROCESSING_WORKER_NOT_READY")
		}
	case "migrate":
		err = migrate(startup, pool)
	case "configure":
		err = configure(startup, pool, c)
	case "check":
		var s Status
		s, err = status(startup, pool, c)
		report["runtime"] = s
		if err == nil && !s.IntakeReady {
			err = failure("OBSERVATION_WORKER_NOT_READY")
		}
	case "inspect-current", "inspect-source-readiness":
		var mapping *SourceMapping
		var batch CurrentSourceBatch
		mapping, err = loadSourceMapping(os.Getenv("LMPS_OBSERVATION_MAPPING_FILE"), c, time.Now().UTC())
		if err == nil {
			batch, err = ReadCurrentSources(startup, pool, c, mapping)
		}
		if err == nil {
			report["batch"] = batch
		}
		if err == nil && action == "inspect-source-readiness" {
			var schemes *QRSchemes
			schemes, err = loadQRSchemes(c, time.Now().UTC())
			facts := []SourceFacts{}
			for _, v := range batch.Records {
				if err != nil {
					break
				}
				var data []byte
				data, err = json.Marshal(v.Payload)
				if err != nil {
					err = failure("SOURCE_FACTS_UNAVAILABLE")
					break
				}
				var f SourceFacts
				f, err = AdaptSource(data, v.SourceID, v.SourceTxTime, v.HeadObservedAt, batch.SnapshotAt, c, mapping, schemes, time.Now().UTC())
				if err == nil {
					facts = append(facts, f)
				}
			}
			if err == nil {
				report["sourceProfile"], err = ProfileSourceFacts(facts, "CURRENT_PROJECTION_HINDSIGHT")
			}
			report["sourceFactsContract"], report["qrContract"], report["readinessContract"] = SourceFactsContract, MPMContract, ReadinessContract
		}
		report["currentSourceContract"] = CurrentSourceContract
		report["coverage"] = "BOUNDED_SAMPLE"
		report["sampleEventIdLimit"] = 1000
		report["lookbackHours"] = 1
		report["readOnly"] = true
		report["dispatchEnabled"] = false
		report["sourceWrites"] = false
		report["projectionOnly"] = true
		report["accountVerified"] = false
		report["coreStatus"] = "BLOCKED"
		report["score"] = nil
	case "inspect-identifiers", "inspect-mapping":
		var groups []identifierGroup
		var mapping *SourceMapping
		if action == "inspect-mapping" {
			mapping, err = loadSourceMapping(os.Getenv("LMPS_OBSERVATION_MAPPING_FILE"), c, time.Now().UTC())
			report["sourceMappingContract"] = SourceMappingContract
			report["mappingVersion"] = "UNMAPPED"
			report["projectionOnly"] = true
			report["coreStatus"] = "BLOCKED"
			report["score"] = nil
			if err == nil && mapping != nil {
				report["mappingVersion"] = mapping.document.Version
				report["mappingSha256"] = mapping.digest
			}
		}
		if err == nil {
			groups, err = inspectIdentifiers(startup, pool, c, mapping, action == "inspect-mapping")
		}
		if err == nil {
			report["groups"] = groups
		}
		report["sampleLimitPerCohort"] = 100
		report["lookbackHours"] = 24
		report["structureContract"] = "lmps-offline-utf16-tlv-30-38-62-v1"
		report["readOnly"] = true
		report["mappingStatus"] = "UNMAPPED"
		report["accountVerified"] = false
		report["sourceWrites"] = false
	case "run", "run-processing", "run-evaluation":
		cancel()
		return run(ctx, pool, c, action)
	}
	if err != nil {
		report["code"] = err.Error()
		_ = json.NewEncoder(os.Stdout).Encode(report)
		return err
	}
	report["code"] = "CHECKS_PASSED"
	if json.NewEncoder(os.Stdout).Encode(report) != nil {
		return failure("OBSERVATION_REPORT_UNAVAILABLE")
	}
	return nil
}
