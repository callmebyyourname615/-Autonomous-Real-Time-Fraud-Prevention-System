package sandbox

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"math/big"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
)

type profileAttempt struct {
	amount   int64
	observed time.Time
	receiver string
}

type analysisEdge struct {
	sender, receiver string
	amount           *big.Int
}

// RunAnalysis has a dedicated restricted pool. It cannot write requests, outcomes or policy.
func (s Store) RunAnalysis(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			operation, cancel := context.WithTimeout(ctx, 30*time.Second)
			start := time.Now()
			err := s.refreshAnalysis(operation)
			cancel()
			s.observe("analysis_refresh", time.Since(start), err != nil)
			if err != nil && ctx.Err() == nil {
				slog.Warn("local_analysis_refresh_unavailable")
			}
		}
	}
}

func (s Store) refreshAnalysis(ctx context.Context) error {
	owner := "SIM-" + rand.Text()
	var member, sender, currency string
	var asOf time.Time
	err := s.Pool.QueryRow(ctx, `SELECT member,sender,currency,as_of FROM sandbox.claim_analysis($1)`, owner).Scan(&member, &sender, &currency, &asOf)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if !syntheticID.MatchString(member) || !syntheticID.MatchString(sender) || currency != "LAK" || asOf.IsZero() {
		return errors.New("analysis job scope unavailable")
	}
	asOf = asOf.UTC()
	end := time.Date(asOf.Year(), asOf.Month(), asOf.Day(), 0, 0, 0, 0, time.UTC)
	rows, err := s.Pool.Query(ctx, `SELECT amount,observed_at,receiver FROM sandbox.analysis_attempts($1,$2,$3,$4,$5)`, member, sender, currency, owner, asOf)
	if err != nil {
		return err
	}
	attempts := []profileAttempt{}
	profileLimit := false
	for rows.Next() {
		if len(attempts) == 50000 {
			profileLimit = true
			break
		}
		var item profileAttempt
		if err := rows.Scan(&item.amount, &item.observed, &item.receiver); err != nil {
			rows.Close()
			return err
		}
		if item.amount <= 0 || !syntheticID.MatchString(item.receiver) || !item.observed.Before(end) || item.observed.Before(end.AddDate(0, 0, -90)) {
			rows.Close()
			return errors.New("analysis attempt source unavailable")
		}
		attempts = append(attempts, item)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	rows, err = s.Pool.Query(ctx, `SELECT sender,receiver,amount,truncated FROM sandbox.analysis_edges($1,$2,$3,$4,$5)`, member, sender, currency, owner, asOf)
	if err != nil {
		return err
	}
	edges := []analysisEdge{}
	graphLimit := false
	for rows.Next() {
		if len(edges) == 5000 {
			graphLimit = true
			break
		}
		var from, to, value string
		var truncated bool
		if err := rows.Scan(&from, &to, &value, &truncated); err != nil {
			rows.Close()
			return err
		}
		amount, valid := new(big.Int).SetString(value, 10)
		if !valid || len(value) > 50 || amount.Sign() <= 0 || amount.String() != value || !syntheticID.MatchString(from) || !syntheticID.MatchString(to) {
			rows.Close()
			return errors.New("analysis graph source unavailable")
		}
		graphLimit = graphLimit || truncated
		edges = append(edges, analysisEdge{sender: from, receiver: to, amount: amount})
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	snapshot := AnalysisSnapshot{SchemaVersion: "synthetic-analysis-snapshot-v1", CalculatedAt: asOf,
		Profiles: buildBehaviorProfiles(attempts, asOf, profileLimit), Graph: buildGraphEvidence(edges, sender, graphLimit)}
	if err := snapshot.validate(asOf); err != nil {
		return err
	}
	body, err := json.Marshal(snapshot)
	if err != nil || len(body) > 65536 {
		return errors.New("analysis snapshot size unavailable")
	}
	var published bool
	err = s.Pool.QueryRow(ctx, `SELECT sandbox.publish_analysis($1,$2,$3,$4,$5,$6)`, member, sender, currency, owner, asOf, body).Scan(&published)
	if err != nil {
		return err
	}
	if !published {
		return errors.New("analysis lease unavailable at publication")
	}
	return nil
}

func buildBehaviorProfiles(attempts []profileAttempt, asOf time.Time, limited bool) []BehaviorProfile {
	end := time.Date(asOf.Year(), asOf.Month(), asOf.Day(), 0, 0, 0, 0, time.UTC)
	result := make([]BehaviorProfile, 0, 3)
	for _, days := range []int{7, 30, 90} {
		p := BehaviorProfile{Days: days, Status: "UNAVAILABLE", Reason: "SOURCE_LIMIT", ActiveHours: []int{}}
		if limited {
			result = append(result, p)
			continue
		}
		values := []int64{}
		observedDays, recipients := map[string]bool{}, map[string]bool{}
		p.ActiveHours = make([]int, 24)
		start := end.AddDate(0, 0, -days)
		for _, item := range attempts {
			if item.observed.Before(start) {
				continue
			}
			values = append(values, item.amount)
			observedDays[item.observed.UTC().Format(time.DateOnly)] = true
			recipients[item.receiver] = true
			p.ActiveHours[item.observed.UTC().Hour()]++
		}
		count, seenDays, distinct := len(values), len(observedDays), len(recipients)
		p.SampleCount, p.ObservedDays, p.DistinctRecipients = &count, &seenDays, &distinct
		p.Status, p.Reason = "SHORT_HISTORY", "FEWER_THAN_20_OBSERVATIONS"
		if count >= 20 {
			sort.Slice(values, func(i, j int) bool { return values[i] < values[j] })
			median := values[count/2]
			if count%2 == 0 {
				lower := values[count/2-1]
				median = lower + (median-lower)/2
			}
			p90, p99 := values[(count*90+99)/100-1], values[(count*99+99)/100-1]
			p.Median, p.P90, p.P99 = &median, &p90, &p99
			p.Status, p.Reason = "AVAILABLE", "LOCAL_OBSERVATIONS_ONLY"
		}
		result = append(result, p)
	}
	return result
}

func buildGraphEvidence(edges []analysisEdge, sender string, limited bool) GraphEvidence {
	g := GraphEvidence{Status: "UNAVAILABLE", Reason: "EDGE_OR_NEIGHBOR_LIMIT", WindowHours: 24}
	if limited {
		return g
	}
	adjacent := map[string]map[string]bool{}
	in, out := map[string]bool{}, map[string]bool{}
	var incoming, outgoing big.Int
	for _, edge := range edges {
		if adjacent[edge.sender] == nil {
			adjacent[edge.sender] = map[string]bool{}
		}
		adjacent[edge.sender][edge.receiver] = true
		if edge.receiver == sender {
			incoming.Add(&incoming, edge.amount)
			if edge.sender != sender {
				in[edge.sender] = true
			}
		}
		if edge.sender == sender {
			outgoing.Add(&outgoing, edge.amount)
			if edge.receiver != sender {
				out[edge.receiver] = true
			}
		}
	}
	reciprocal, cycles := 0, 0
	for first := range out {
		if in[first] {
			reciprocal++
		}
		for second := range adjacent[first] {
			if second != sender && second != first && adjacent[second][sender] {
				cycles++
			}
		}
	}
	count, fanIn, fanOut := len(edges), len(in), len(out)
	g.Status, g.Reason = "AVAILABLE", "LOCAL_NEIGHBORHOOD_ONLY"
	g.EdgeCount, g.FanIn, g.FanOut, g.ReciprocalPeers, g.CyclesDepth3 = &count, &fanIn, &fanOut, &reciprocal, &cycles
	g.TurnoverBps = ratioBps(&outgoing, &incoming)
	return g
}
