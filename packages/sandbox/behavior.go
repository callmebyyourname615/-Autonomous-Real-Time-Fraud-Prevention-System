package sandbox

import (
	"context"
	"errors"
	"math/big"
	"time"

	"github.com/jackc/pgx/v5"
)

const BehaviorVersion = "synthetic-behavior-context-v2"

type FlowWindow struct {
	Minutes              int     `json:"minutes"`
	IncomingCount        int     `json:"incomingCount"`
	OutgoingCount        int     `json:"outgoingCount"`
	IncomingSenders      int     `json:"incomingSenders"`
	IncomingLak          string  `json:"incomingLak"`
	OutgoingLak          string  `json:"outgoingLak"`
	ProjectedOutgoingLak string  `json:"projectedOutgoingLak"`
	ProjectedTurnoverBps *string `json:"projectedTurnoverBps"`
}

type FlowEvidence struct {
	Status        string       `json:"status"`
	Reason        string       `json:"reason"`
	SourceLimit   int          `json:"sourceLimit"`
	LatestKnownAt *time.Time   `json:"latestKnownAt"`
	Windows       []FlowWindow `json:"windows"`
}

type BehaviorProfile struct {
	Days               int    `json:"days"`
	Status             string `json:"status"`
	Reason             string `json:"reason"`
	SampleCount        *int   `json:"sampleCount"`
	ObservedDays       *int   `json:"observedDays"`
	DistinctRecipients *int   `json:"distinctRecipients"`
	Median             *int64 `json:"medianLak"`
	P90                *int64 `json:"p90Lak"`
	P99                *int64 `json:"p99Lak"`
	ActiveHours        []int  `json:"activeHoursUtc"`
}

type GraphEvidence struct {
	Status          string  `json:"status"`
	Reason          string  `json:"reason"`
	WindowHours     int     `json:"windowHours"`
	EdgeCount       *int    `json:"edgeCount"`
	FanIn           *int    `json:"fanIn"`
	FanOut          *int    `json:"fanOut"`
	ReciprocalPeers *int    `json:"reciprocalPeers"`
	CyclesDepth3    *int    `json:"cyclesDepth3"`
	TurnoverBps     *string `json:"turnoverBps"`
}

type AnalysisSnapshot struct {
	SchemaVersion string            `json:"schemaVersion"`
	CalculatedAt  time.Time         `json:"calculatedAt"`
	Profiles      []BehaviorProfile `json:"profiles"`
	Graph         GraphEvidence     `json:"graph"`
}

type BehaviorEvidence struct {
	SchemaVersion  string            `json:"schemaVersion"`
	AsOf           time.Time         `json:"asOf"`
	Basis          string            `json:"basis"`
	Flows          FlowEvidence      `json:"flows"`
	AnalysisStatus string            `json:"analysisStatus"`
	AnalysisReason string            `json:"analysisReason"`
	Snapshot       *AnalysisSnapshot `json:"snapshot"`
}

func ratioBps(numerator, denominator *big.Int) *string {
	if denominator.Sign() == 0 {
		return nil
	}
	value := new(big.Int).Mul(numerator, big.NewInt(10000))
	result := value.Quo(value, denominator).String()
	return &result
}

func runtimeBehavior(ctx context.Context, tx pgx.Tx, p Payment, now time.Time) (*BehaviorEvidence, error) {
	result := &BehaviorEvidence{SchemaVersion: BehaviorVersion, AsOf: now,
		Basis: "LOCAL_RETAINED_OBSERVATIONS_NOT_ACCOUNT_BALANCES", AnalysisStatus: "UNAVAILABLE", AnalysisReason: "MISSING_OR_STALE"}
	flows, err := runtimeFlowWindows(ctx, tx, p, now)
	if err != nil {
		return nil, err
	}
	result.Flows = flows
	var body []byte
	if err := tx.QueryRow(ctx, `SELECT sandbox.read_analysis($1,$2,$3,$4)`, p.Member, p.Sender, p.Currency, now).Scan(&body); err != nil {
		return nil, err
	}
	if len(body) > 0 {
		result.Snapshot = &AnalysisSnapshot{}
		if decodeControl(body, result.Snapshot) != nil || result.Snapshot.validate(now) != nil {
			return nil, errors.New("retained analysis snapshot unavailable")
		}
		result.AnalysisStatus, result.AnalysisReason = "AVAILABLE", "LOCAL_OBSERVATIONS_ONLY"
	}
	return result, nil
}

func (s AnalysisSnapshot) validate(now time.Time) error {
	invalid := errors.New("invalid behavior analysis snapshot")
	if s.SchemaVersion != "synthetic-analysis-snapshot-v1" || s.CalculatedAt.IsZero() ||
		s.CalculatedAt.After(now) || !now.Before(s.CalculatedAt.Add(10*time.Minute)) || len(s.Profiles) != 3 {
		return invalid
	}
	for i, p := range s.Profiles {
		if p.Days != [3]int{7, 30, 90}[i] {
			return invalid
		}
		if p.Status == "UNAVAILABLE" {
			if p.Reason != "SOURCE_LIMIT" || p.SampleCount != nil || p.ObservedDays != nil || p.DistinctRecipients != nil ||
				p.Median != nil || p.P90 != nil || p.P99 != nil || len(p.ActiveHours) != 0 {
				return invalid
			}
			continue
		}
		if p.SampleCount == nil || *p.SampleCount < 0 || *p.SampleCount > 50000 || p.ObservedDays == nil ||
			*p.ObservedDays < 0 || *p.ObservedDays > min(p.Days, *p.SampleCount) || p.DistinctRecipients == nil ||
			*p.DistinctRecipients < 0 || *p.DistinctRecipients > *p.SampleCount || len(p.ActiveHours) != 24 {
			return invalid
		}
		if *p.SampleCount > 0 && (*p.ObservedDays == 0 || *p.DistinctRecipients == 0) {
			return invalid
		}
		total := 0
		for _, count := range p.ActiveHours {
			if count < 0 || count > *p.SampleCount {
				return invalid
			}
			total += count
		}
		if total != *p.SampleCount {
			return invalid
		}
		if p.Status == "SHORT_HISTORY" {
			if p.Reason != "FEWER_THAN_20_OBSERVATIONS" || *p.SampleCount >= 20 || p.Median != nil || p.P90 != nil || p.P99 != nil {
				return invalid
			}
		} else if p.Status != "AVAILABLE" || p.Reason != "LOCAL_OBSERVATIONS_ONLY" || *p.SampleCount < 20 ||
			p.Median == nil || *p.Median <= 0 || p.P90 == nil || *p.P90 < *p.Median || p.P99 == nil || *p.P99 < *p.P90 {
			return invalid
		}
	}
	g := s.Graph
	if g.WindowHours != 24 {
		return invalid
	}
	if g.Status == "UNAVAILABLE" {
		if g.Reason != "EDGE_OR_NEIGHBOR_LIMIT" || g.EdgeCount != nil || g.FanIn != nil || g.FanOut != nil ||
			g.ReciprocalPeers != nil || g.CyclesDepth3 != nil || g.TurnoverBps != nil {
			return invalid
		}
		return nil
	}
	if g.Status != "AVAILABLE" || g.Reason != "LOCAL_NEIGHBORHOOD_ONLY" || g.EdgeCount == nil || *g.EdgeCount < 0 || *g.EdgeCount > 5000 {
		return invalid
	}
	for _, count := range []*int{g.FanIn, g.FanOut, g.ReciprocalPeers, g.CyclesDepth3} {
		if count == nil || *count < 0 || *count > *g.EdgeCount {
			return invalid
		}
	}
	if *g.ReciprocalPeers > min(*g.FanIn, *g.FanOut) {
		return invalid
	}
	if g.TurnoverBps != nil {
		value, ok := new(big.Int).SetString(*g.TurnoverBps, 10)
		if len(*g.TurnoverBps) > 50 || !ok || value.Sign() < 0 || value.String() != *g.TurnoverBps {
			return invalid
		}
	}
	return nil
}
