package sandbox

import (
	"context"
	"errors"
	"slices"
)

// CheckFeatureStorage checks actual restricted reads and enabled source projections.
func (s Store) CheckFeatureStorage(ctx context.Context) error {
	if !s.ActivityCounters && !s.BehaviorAnalysis {
		return nil
	}
	if s.Pool == nil || (s.BehaviorAnalysis && !s.ActivityCounters) {
		return errors.New("behavior feature storage is not configured")
	}
	for _, query := range []string{
		`SELECT request_id,member,sender,receiver,currency,amount,observed_at FROM sandbox.account_attempts LIMIT 0`,
		`SELECT member,sender,currency,bucket,receiver,attempts,amount,last_seen FROM sandbox.activity_seconds LIMIT 0`,
	} {
		if _, err := s.Pool.Exec(ctx, query); err != nil {
			return err
		}
	}
	var enabled bool
	err := s.Pool.QueryRow(ctx, `SELECT count(*)=3 FROM pg_trigger WHERE NOT tgisinternal AND tgenabled IN('O','A')
	 AND ((tgrelid='sandbox.mock_requests'::regclass AND tgname='project_account_attempt')
	 OR(tgrelid='sandbox.mock_requests'::regclass AND tgname='serialize_account_activity')
	 OR(tgrelid='sandbox.account_attempts'::regclass AND tgname='accumulate_activity_second'))`).Scan(&enabled)
	if err != nil || !enabled {
		return errors.New("durable activity projections are disabled or unavailable")
	}
	if !s.BehaviorAnalysis {
		return nil
	}
	if _, err := s.Pool.Exec(ctx, `SELECT request_id,sender,receiver,amount,occurred_at,known_at FROM sandbox.successful_flows LIMIT 0`); err != nil {
		return err
	}
	err = s.Pool.QueryRow(ctx, `SELECT to_regclass('sandbox.analysis_reviews') IS NOT NULL
	 AND has_function_privilege(current_user,'sandbox.read_analysis(text,text,text,timestamptz)','EXECUTE')
	 AND (SELECT count(*)=3 FROM pg_trigger WHERE NOT tgisinternal AND tgenabled IN('O','A')
	 AND ((tgrelid='sandbox.mock_events'::regclass AND tgname='project_successful_flow')
	 OR(tgrelid='sandbox.account_attempts'::regclass AND tgname='schedule_analysis')
	 OR(tgrelid='sandbox.successful_flows'::regclass AND tgname='schedule_flow_analysis')))`,
	).Scan(&enabled)
	if err != nil || !enabled {
		return errors.New("behavior projections or snapshot access unavailable")
	}
	return nil
}

func (s Store) CheckAnalysisStorage(ctx context.Context, expected []string) error {
	if s.Pool == nil || len(expected) == 0 || len(expected) > 100 {
		return errors.New("explicit analysis member scope required")
	}
	wanted := slices.Clone(expected)
	slices.Sort(wanted)
	for n, member := range wanted {
		if !syntheticID.MatchString(member) || (n > 0 && member == wanted[n-1]) {
			return errors.New("invalid analysis member scope")
		}
	}
	var actual []string
	var allowed bool
	err := s.Pool.QueryRow(ctx, `SELECT sandbox.analytics_actor(),to_regclass('sandbox.analysis_reviews') IS NOT NULL
	 AND has_function_privilege(current_user,'sandbox.claim_analysis(text)','EXECUTE')
	 AND has_function_privilege(current_user,'sandbox.analysis_attempts(text,text,text,text,timestamptz)','EXECUTE')
	 AND has_function_privilege(current_user,'sandbox.analysis_edges(text,text,text,text,timestamptz)','EXECUTE')
	 AND has_function_privilege(current_user,'sandbox.publish_analysis(text,text,text,text,timestamptz,jsonb)','EXECUTE')
	 AND has_function_privilege(current_user,'sandbox.analysis_status()','EXECUTE')
	 AND NOT has_function_privilege(current_user,'sandbox.review_analysis_job(text,text,text,text,bigint,text)','EXECUTE')`).Scan(&actual, &allowed)
	slices.Sort(actual)
	if err != nil || !allowed || !slices.Equal(actual, wanted) {
		return errors.New("analysis permissions or configured member scope unavailable")
	}
	return nil
}
