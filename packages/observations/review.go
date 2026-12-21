package observations

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const CoreReviewContract = "lmps-core-review-v1"

type ReviewMetric struct {
	Member    string  `json:"member"`
	Direction string  `json:"direction"`
	Samples   int     `json:"samples"`
	Minimum   *string `json:"minimum"`
	P50       *string `json:"p50"`
	P95       *string `json:"p95"`
	P99       *string `json:"p99"`
	Maximum   *string `json:"maximum"`
	MeanExact *string `json:"meanExact"`
}

type ReviewWindow struct {
	Minutes         int            `json:"minutes"`
	ExpectedCutoffs int            `json:"expectedCapturedCutoffs"`
	Samples         int            `json:"samples"`
	MissingCutoffs  int            `json:"missingCutoffs"`
	WarmingSamples  int            `json:"warmingSamples"`
	Metrics         []ReviewMetric `json:"metrics"`
}

type ReviewRule struct {
	ID        string `json:"id"`
	Evaluated int    `json:"evaluatedWindows"`
	Matched   int    `json:"matchedWindows"`
	Warming   int    `json:"warmingWindows"`
}

type ReviewCandidate struct {
	State        string       `json:"state"`
	Version      string       `json:"version,omitempty"`
	SHA256       string       `json:"sha256,omitempty"`
	Eligible     int          `json:"eligibleSnapshots"`
	DateExcluded int          `json:"dateExcludedSnapshots"`
	Complete     int          `json:"completeSnapshotEvaluations"`
	Matched      int          `json:"matchedRuleWindows"`
	Rules        []ReviewRule `json:"rules"`
}

type CoreReview struct {
	Contract       string          `json:"reviewContract"`
	Configuration  string          `json:"configuration"`
	SnapshotAt     time.Time       `json:"snapshotAt"`
	ScopeExpiresAt time.Time       `json:"scopeExpiresAt"`
	FromExclusive  time.Time       `json:"fromMinuteExclusive"`
	ToInclusive    time.Time       `json:"toMinuteInclusive"`
	LookbackHours  int             `json:"lookbackHours"`
	CaptureStarted time.Time       `json:"captureStartedAt"`
	Samples        int             `json:"verifiedSnapshots"`
	NoRuleset      int             `json:"retainedNoRulesetResults"`
	GapMinutes     int             `json:"recordedGapMinutes"`
	JobStates      map[string]int  `json:"jobStates"`
	Baseline       []ReviewWindow  `json:"baseline"`
	Candidate      ReviewCandidate `json:"candidate"`
	CountBasis     string          `json:"countBasis"`
	TimeBasis      string          `json:"timeBasis"`
	Coverage       string          `json:"coverage"`
	Calibration    string          `json:"calibrationStatus"`
}

func reviewMetric(member, direction string, values []string) ReviewMetric {
	r := ReviewMetric{Member: member, Direction: direction, Samples: len(values)}
	if len(values) == 0 {
		return r
	}
	counts := make([]*big.Int, len(values))
	sum := new(big.Int)
	for i, value := range values {
		counts[i], _ = new(big.Int).SetString(value, 10)
		sum.Add(sum, counts[i])
	}
	sort.Slice(counts, func(i, j int) bool { return counts[i].Cmp(counts[j]) < 0 })
	quantile := func(percent int) *string {
		value := counts[(len(counts)*percent+99)/100-1].String()
		return &value
	}
	minimum, maximum := counts[0].String(), counts[len(counts)-1].String()
	mean := new(big.Rat).SetFrac(sum, big.NewInt(int64(len(counts)))).RatString()
	r.Minimum, r.Maximum, r.MeanExact = &minimum, &maximum, &mean
	r.P50, r.P95, r.P99 = quantile(50), quantile(95), quantile(99)
	return r
}

// Review retained snapshots only: missing minutes are evidence gaps, never inferred zero traffic.
func reviewCore(ctx context.Context, pool *pgxpool.Pool, c *Configuration) (CoreReview, error) {
	r := CoreReview{Contract: CoreReviewContract, Configuration: c.id, ScopeExpiresAt: c.ExpiresAt.UTC(), LookbackHours: 24,
		JobStates: map[string]int{}, Baseline: []ReviewWindow{}, Candidate: ReviewCandidate{State: "NO_CANDIDATE", Rules: []ReviewRule{}},
		CountBasis: "DISTINCT_DATABASE_SOURCE_KEY", TimeBasis: "FIRST_PREPARATION_UTC", Coverage: "VERIFIED_RETAINED_EVALUATION_SNAPSHOTS",
		Calibration: "DESCRIPTIVE_ONLY_NO_APPROVED_THRESHOLD"}
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return CoreReview{}, failure("REVIEW_READ_UNAVAILABLE")
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(ctx, "SET LOCAL statement_timeout='5s'; SET LOCAL lock_timeout='1s'"); err != nil {
		return CoreReview{}, failure("REVIEW_READ_UNAVAILABLE")
	}
	if err = verifyProcessingBase(ctx, tx, c); err != nil {
		return CoreReview{}, err
	}
	var valid bool
	if tx.QueryRow(ctx, `SELECT
 (SELECT count(*)=1 AND max(version)=1 AND min(sha256)=$1 FROM fraud_processing.schema_migrations)
 AND (SELECT count(*)=1 AND max(version)=1 AND min(sha256)=$2 FROM fraud_processing.normalization_migrations)
 AND (SELECT count(*)=1 AND max(version)=1 AND min(sha256)=$3 FROM fraud_processing.activity_migrations)
 AND (SELECT count(*)=1 AND max(version)=1 AND min(sha256)=$4 FROM fraud_processing.evaluation_migrations)`,
		processingDigest(), normalizationRuntimeDigest(), activityDigest(), evaluationDigest()).Scan(&valid) != nil || !valid {
		return CoreReview{}, failure("REVIEW_SCHEMA_WITNESS_MISMATCH")
	}
	if tx.QueryRow(ctx, `SELECT transaction_timestamp(),started_at FROM fraud_processing.activity_captures
 WHERE consumer=$1 AND configuration=$2`, c.Consumer, c.id).Scan(&r.SnapshotAt, &r.CaptureStarted) != nil || r.CaptureStarted.After(r.SnapshotAt) {
		return CoreReview{}, failure("REVIEW_CAPTURE_UNAVAILABLE")
	}
	r.SnapshotAt, r.CaptureStarted = r.SnapshotAt.UTC(), r.CaptureStarted.UTC()
	r.ToInclusive = r.SnapshotAt.Truncate(time.Minute)
	r.FromExclusive = r.ToInclusive.Add(-24 * time.Hour)
	policy, err := loadActivityRules(os.Getenv("LMPS_OBSERVATION_ACTIVITY_RULES_FILE"), c, r.SnapshotAt)
	if err != nil {
		return CoreReview{}, err
	}
	if policy != nil {
		if tx.QueryRow(ctx, `SELECT NOT EXISTS(SELECT FROM fraud_processing.evaluation_policies
 WHERE consumer=$1 AND configuration=$2 AND version=$3 AND digest<>$4)`, c.Consumer, c.id, policy.document.Version, policy.digest).Scan(&valid) != nil || !valid {
			return CoreReview{}, failure("REVIEW_CANDIDATE_VERSION_CONFLICT")
		}
		r.Candidate.State, r.Candidate.Version, r.Candidate.SHA256 = "DECLARED_NO_ELIGIBLE_SNAPSHOTS", policy.document.Version, policy.digest
		for _, rule := range policy.document.Rules {
			r.Candidate.Rules = append(r.Candidate.Rules, ReviewRule{ID: rule.ID})
		}
	}
	rows, err := tx.Query(ctx, `SELECT r.minute_end,
 CASE WHEN octet_length(j.input::text)<=1048576 THEN j.input END,
 encode(j.input_digest,'hex'),
	 j.state='DONE' AND b.id IS NOT NULL AND r.binding=j.binding AND r.input_digest=j.input_digest
 AND r.activity_only AND NOT r.dispatch_enabled AND r.score IS NULL
 AND (b.policy_digest IS NULL OR(p.digest IS NOT NULL
  AND p.digest=encode(sha256(convert_to(p.document,'UTF8')),'hex')
  AND (j.input->>'snapshotAt')::timestamptz>=p.issued_at AND (j.input->>'snapshotAt')::timestamptz<p.expires_at
  AND r.recorded_at<p.expires_at))
 AND r.evaluation=fraud_processing.expected_evaluation(j.input,p.document,b.policy_digest),
 r.evaluation->>'ruleSetState'
 FROM fraud_processing.evaluation_results r
 LEFT JOIN fraud_processing.evaluation_jobs j USING(minute_end,consumer,configuration)
 LEFT JOIN fraud_processing.evaluation_bindings b ON b.id=r.binding AND b.consumer=r.consumer AND b.configuration=r.configuration
 LEFT JOIN fraud_processing.evaluation_policies p ON p.consumer=b.consumer AND p.configuration=b.configuration AND p.digest=b.policy_digest
 WHERE r.consumer=$1 AND r.configuration=$2 AND r.minute_end>$3 AND r.minute_end<=$4
 ORDER BY r.minute_end LIMIT 1441`, c.Consumer, c.id, r.FromExclusive, r.ToInclusive)
	if err != nil {
		return CoreReview{}, failure("REVIEW_SNAPSHOTS_UNAVAILABLE")
	}
	defer rows.Close()
	values := map[int]map[string][]string{}
	samples, warming := map[int]int{}, map[int]int{}
	for _, width := range []int{1, 5, 60} {
		values[width] = map[string][]string{}
	}
	totalBytes := 0
	for rows.Next() {
		var minute time.Time
		var raw []byte
		var digest, retainedState string
		var consistent bool
		if rows.Scan(&minute, &raw, &digest, &consistent, &retainedState) != nil || !consistent || len(raw) == 0 {
			return CoreReview{}, failure("REVIEW_SNAPSHOT_OR_RESULT_MISMATCH")
		}
		r.Samples++
		totalBytes += len(raw)
		if r.Samples > 1440 || totalBytes > 64*1024*1024 {
			return CoreReview{}, failure("REVIEW_DATA_BUDGET_EXCEEDED")
		}
		h := sha256.Sum256(raw)
		var batch ActivityReport
		if hex.EncodeToString(h[:]) != digest || json.Unmarshal(raw, &batch) != nil || batch.Configuration != c.id ||
			!batch.SnapshotAt.UTC().Truncate(time.Minute).Equal(minute) || batch.Runtime.CaptureStartedAt == nil ||
			!batch.Runtime.CaptureStartedAt.Equal(r.CaptureStarted) || batch.SnapshotAt.After(r.SnapshotAt) ||
			!batch.Runtime.Normalization.Ready || !batch.Runtime.Normalization.Processing.Ready || !batch.Runtime.Normalization.Processing.Intake.IntakeReady {
			return CoreReview{}, failure("REVIEW_INPUT_WITNESS_MISMATCH")
		}
		if _, err = EvaluateActivityRules(batch, nil); err != nil {
			return CoreReview{}, err
		}
		if retainedState == "NO_RULESET" {
			r.NoRuleset++
		}
		for _, window := range batch.Windows {
			if len(window.Members) != len(c.Members) {
				return CoreReview{}, failure("REVIEW_INPUT_MEMBER_MISMATCH")
			}
			seen := map[string]bool{}
			for _, m := range window.Members {
				seen[m.Member] = true
			}
			for _, member := range c.Members {
				if !seen[member] {
					return CoreReview{}, failure("REVIEW_INPUT_MEMBER_MISMATCH")
				}
			}
			if !window.CaptureCoversWindow {
				warming[window.Minutes]++
				continue
			}
			samples[window.Minutes]++
			for _, m := range window.Members {
				values[window.Minutes][m.Member+":INCOMING"] = append(values[window.Minutes][m.Member+":INCOMING"], m.Incoming)
				values[window.Minutes][m.Member+":OUTGOING"] = append(values[window.Minutes][m.Member+":OUTGOING"], m.Outgoing)
			}
		}
		if policy != nil {
			if batch.SnapshotAt.Before(policy.document.IssuedAt) || !batch.SnapshotAt.Before(policy.document.ExpiresAt) {
				r.Candidate.DateExcluded++
				continue
			}
			preview, err := EvaluateActivityRules(batch, policy)
			if err != nil {
				return CoreReview{}, err
			}
			r.Candidate.Eligible++
			r.Candidate.Matched += preview.MatchedRules
			if preview.EvaluationComplete {
				r.Candidate.Complete++
			}
			for i, rule := range preview.Results {
				switch rule.State {
				case "MATCH":
					r.Candidate.Rules[i].Matched++
					fallthrough
				case "NO_MATCH":
					r.Candidate.Rules[i].Evaluated++
				case "WARMING_UP":
					r.Candidate.Rules[i].Warming++
				}
			}
		}
	}
	if rows.Err() != nil {
		return CoreReview{}, failure("REVIEW_SNAPSHOT_READ_INCOMPLETE")
	}
	rows.Close()
	if r.Candidate.Eligible > 0 {
		r.Candidate.State = "DESCRIPTIVE_REPLAY_ONLY"
	}
	firstFullMinute := r.CaptureStarted.Truncate(time.Minute)
	if firstFullMinute.Before(r.CaptureStarted) {
		firstFullMinute = firstFullMinute.Add(time.Minute)
	}
	for _, width := range []int{1, 5, 60} {
		first := firstFullMinute.Add(time.Duration(width) * time.Minute)
		if !first.After(r.FromExclusive) {
			first = r.FromExclusive.Add(time.Minute)
		}
		expected := 0
		if !first.After(r.ToInclusive) {
			expected = int(r.ToInclusive.Sub(first)/time.Minute) + 1
		}
		w := ReviewWindow{Minutes: width, ExpectedCutoffs: expected, Samples: samples[width], MissingCutoffs: expected - samples[width], WarmingSamples: warming[width], Metrics: []ReviewMetric{}}
		if w.MissingCutoffs < 0 {
			return CoreReview{}, failure("REVIEW_SAMPLE_COVERAGE_INVALID")
		}
		for _, member := range c.Members {
			for _, direction := range []string{"INCOMING", "OUTGOING"} {
				w.Metrics = append(w.Metrics, reviewMetric(member, direction, values[width][member+":"+direction]))
			}
		}
		r.Baseline = append(r.Baseline, w)
	}
	var states []byte
	if tx.QueryRow(ctx, `SELECT COALESCE(jsonb_object_agg(state,n),'{}'::jsonb) FROM(
 SELECT state,count(*) AS n FROM fraud_processing.evaluation_jobs WHERE consumer=$1 AND configuration=$2
 AND minute_end>$3 AND minute_end<=$4 GROUP BY state)s`, c.Consumer, c.id, r.FromExclusive, r.ToInclusive).Scan(&states) != nil || json.Unmarshal(states, &r.JobStates) != nil {
		return CoreReview{}, failure("REVIEW_JOB_COUNTS_UNAVAILABLE")
	}
	if tx.QueryRow(ctx, `SELECT COALESCE(sum(extract(epoch FROM(least(to_minute,$4::timestamptz+interval '1 minute')-
 greatest(from_minute,$3::timestamptz+interval '1 minute')))/60),0)::integer FROM fraud_processing.evaluation_gaps
 WHERE consumer=$1 AND configuration=$2 AND from_minute<=$4 AND to_minute>$3::timestamptz+interval '1 minute'`,
		c.Consumer, c.id, r.FromExclusive, r.ToInclusive).Scan(&r.GapMinutes) != nil {
		return CoreReview{}, failure("REVIEW_GAP_COUNTS_UNAVAILABLE")
	}
	if tx.Commit(ctx) != nil {
		return CoreReview{}, failure("REVIEW_READ_COMMIT_UNAVAILABLE")
	}
	// Recheck outside the old snapshot so a concurrent scope change cannot publish a stale review.
	var finished time.Time
	if pool.QueryRow(ctx, `SELECT clock_timestamp(),EXISTS(SELECT FROM fraud_ingest.principals p JOIN fraud_ingest.configurations c ON c.id=p.configuration
	 WHERE p.login=$1 AND c.consumer=p.login AND c.id=$2 AND p.enabled AND c.expires_at>clock_timestamp())`, c.Consumer, c.id).Scan(&finished, &valid) != nil || !valid {
		return CoreReview{}, failure("REVIEW_SCOPE_CHANGED_OR_EXPIRED")
	}
	if policy != nil && !finished.Before(policy.document.ExpiresAt) {
		return CoreReview{}, failure("REVIEW_CANDIDATE_EXPIRED")
	}
	return r, nil
}
