package sandbox

import (
	"context"
	"errors"
	"time"
)

func (h *MockHandler) Drain() { h.draining.Store(true) }

func (h *MockHandler) Ready(ctx context.Context) bool {
	if h.draining.Load() || h.store.Pool.Ping(ctx) != nil {
		return false
	}
	if h.store.CheckFeatureStorage(ctx) != nil {
		return false
	}
	if h.store.Profiles != nil && !h.store.Profiles.current(h.now()) {
		return false
	}
	for member := range h.keys {
		if h.store.Rules != nil && h.store.Rules.Scope(member, "SIM-TRANSFER", h.now()) != nil {
			return false
		}
		if _, err := h.store.Policy.scope(member, "SIM-TRANSFER", h.now()); err != nil {
			return false
		}
	}
	return true
}

type RecoveryQuery struct {
	Actor       string    `json:"actor"`
	Member      string    `json:"member"`
	From        time.Time `json:"from"`
	Until       time.Time `json:"until"`
	RequestedAt time.Time `json:"requestedAt"`
}

type RecoveryItem struct {
	RequestID  string    `json:"requestId"`
	State      string    `json:"state"`
	ObservedAt time.Time `json:"observedAt"`
	AgeSeconds float64   `json:"ageSeconds"`
}

type RecoveryResult struct {
	Mode      string         `json:"mode"`
	Items     []RecoveryItem `json:"items"`
	Truncated bool           `json:"truncated"`
}

func (s Store) Recovery(ctx context.Context, q RecoveryQuery) (RecoveryResult, error) {
	result := RecoveryResult{Mode: "SYNTHETIC", Items: []RecoveryItem{}}
	if !syntheticID.MatchString(q.Member) || q.From.IsZero() || !q.Until.After(q.From) || q.Until.Sub(q.From) > 24*time.Hour {
		return result, errors.New("invalid recovery range")
	}
	rows, err := s.Pool.Query(ctx, `SELECT request_id,state,observed_at,
		greatest(extract(epoch FROM statement_timestamp()-observed_at),0)::double precision
		FROM sandbox.mock_requests WHERE member=$1 AND state IN ('READY','SENDING','UNKNOWN')
		AND observed_at >= $2 AND observed_at < $3 ORDER BY observed_at,request_id LIMIT 51`, q.Member, q.From, q.Until)
	if err != nil {
		return result, err
	}
	defer rows.Close()
	for rows.Next() {
		var item RecoveryItem
		if err := rows.Scan(&item.RequestID, &item.State, &item.ObservedAt, &item.AgeSeconds); err != nil {
			return result, err
		}
		if len(result.Items) == 50 {
			result.Truncated = true
			break
		}
		result.Items = append(result.Items, item)
	}
	return result, rows.Err()
}
