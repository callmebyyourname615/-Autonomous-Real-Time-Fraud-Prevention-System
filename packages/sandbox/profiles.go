package sandbox

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"sort"
	"time"
)

const ProfileVersion = "synthetic-daily-profile-v1"

type ProfileObservation struct {
	Member   string    `json:"member"`
	Sender   string    `json:"sender"`
	Currency string    `json:"currency"`
	Day      string    `json:"day"`
	KnownAt  time.Time `json:"knownAt"`
	Amount   int64     `json:"amountLak"`
}

type profileScope struct{ member, sender, currency string }

// ProfileCatalog is trusted startup input, never a caller-supplied payment field.
type ProfileCatalog struct {
	Mode          string               `json:"mode"`
	SchemaVersion string               `json:"schemaVersion"`
	Version       string               `json:"version"`
	IssuedAt      time.Time            `json:"issuedAt"`
	ExpiresAt     time.Time            `json:"expiresAt"`
	MaxAgeSeconds int64                `json:"maxAgeSeconds"`
	Observations  []ProfileObservation `json:"observations"`
	digest        string
	index         map[profileScope][]ProfileObservation
}

type ProfileWindow struct {
	Days                 int        `json:"days"`
	StartDay             string     `json:"startDay"`
	EndDayExclusive      string     `json:"endDayExclusive"`
	ObservedDays         int        `json:"observedDays"`
	CoverageBps          int        `json:"coverageBps"`
	Status               string     `json:"status"`
	Reason               string     `json:"reason"`
	Median               *int64     `json:"medianLak"`
	LatestKnownAt        *time.Time `json:"latestKnownAt"`
	LatestObservationDay *string    `json:"latestObservationDay"`
	AgeSeconds           *int64     `json:"ageSeconds"`
}

type ProfileEvidence struct {
	SchemaVersion  string          `json:"schemaVersion"`
	CatalogVersion string          `json:"catalogVersion"`
	CatalogDigest  string          `json:"catalogSha256"`
	AsOf           time.Time       `json:"asOf"`
	Calendar       string          `json:"calendar"`
	Basis          string          `json:"basis"`
	MaxAgeSeconds  int64           `json:"maxAgeSeconds"`
	Windows        []ProfileWindow `json:"windows"`
}

func VerifyProfiles(body, signature []byte, key ed25519.PublicKey, now time.Time) (*ProfileCatalog, error) {
	invalid := errors.New("invalid or expired signed synthetic profile catalog")
	if len(body) > 4<<20 || len(signature) > 1024 || len(key) != ed25519.PublicKeySize {
		return nil, invalid
	}
	sig, err := base64.StdEncoding.DecodeString(string(signature))
	if err != nil || !ed25519.Verify(key, body, sig) {
		return nil, invalid
	}
	var catalog ProfileCatalog
	if decodeControl(body, &catalog) != nil || catalog.Mode != "SYNTHETIC" || catalog.SchemaVersion != ProfileVersion || !syntheticID.MatchString(catalog.Version) || catalog.IssuedAt.IsZero() || catalog.ExpiresAt.IsZero() || now.Before(catalog.IssuedAt) || !now.Before(catalog.ExpiresAt) || !catalog.IssuedAt.Before(catalog.ExpiresAt) || catalog.ExpiresAt.Sub(catalog.IssuedAt) > 7*24*time.Hour || catalog.MaxAgeSeconds < 1 || catalog.MaxAgeSeconds > 7*86400 || len(catalog.Observations) == 0 || len(catalog.Observations) > 10000 {
		return nil, invalid
	}
	catalog.index = map[profileScope][]ProfileObservation{}
	seen := map[struct {
		scope profileScope
		day   string
	}]bool{}
	for _, row := range catalog.Observations {
		day, err := time.Parse("2006-01-02", row.Day)
		scope := profileScope{row.Member, row.Sender, row.Currency}
		id := struct {
			scope profileScope
			day   string
		}{scope, row.Day}
		if err != nil || !syntheticID.MatchString(row.Member) || !syntheticID.MatchString(row.Sender) || row.Currency != "LAK" || row.Amount <= 0 || row.KnownAt.IsZero() || row.KnownAt.Before(day.AddDate(0, 0, 1)) || seen[id] {
			return nil, invalid
		}
		seen[id] = true
		catalog.index[scope] = append(catalog.index[scope], row)
	}
	digest := sha256.Sum256(body)
	catalog.digest = hex.EncodeToString(digest[:])
	return &catalog, nil
}

func (p *ProfileCatalog) current(now time.Time) bool {
	return p != nil && !now.Before(p.IssuedAt) && now.Before(p.ExpiresAt)
}

// Snapshot uses complete UTC days and only observations whose declared knowledge time has arrived.
func (p *ProfileCatalog) Snapshot(member, sender, currency string, asOf time.Time) ProfileEvidence {
	asOf = asOf.UTC()
	end := time.Date(asOf.Year(), asOf.Month(), asOf.Day(), 0, 0, 0, 0, time.UTC)
	evidence := ProfileEvidence{SchemaVersion: ProfileVersion, CatalogVersion: p.Version, CatalogDigest: p.digest, AsOf: asOf, Calendar: "UTC", Basis: "SYNTHETIC_DAILY_REFERENCE_AMOUNTS", MaxAgeSeconds: p.MaxAgeSeconds, Windows: []ProfileWindow{}}
	for _, days := range []int{7, 30, 90} {
		start := end.AddDate(0, 0, -days)
		window := ProfileWindow{Days: days, StartDay: start.Format("2006-01-02"), EndDayExclusive: end.Format("2006-01-02"), Status: "UNAVAILABLE", Reason: "INSUFFICIENT_HISTORY"}
		var values []int64
		if p.current(asOf) {
			for _, row := range p.index[profileScope{member, sender, currency}] {
				if row.Day >= window.StartDay && row.Day < window.EndDayExclusive && !row.KnownAt.After(asOf) {
					values = append(values, row.Amount)
					if window.LatestObservationDay == nil || row.Day > *window.LatestObservationDay {
						day := row.Day
						window.LatestObservationDay = &day
					}
					if window.LatestKnownAt == nil || row.KnownAt.After(*window.LatestKnownAt) {
						known := row.KnownAt.UTC()
						window.LatestKnownAt = &known
					}
				}
			}
		} else {
			window.Reason = "CATALOG_NOT_CURRENT"
		}
		window.ObservedDays = len(values)
		window.CoverageBps = len(values) * 10000 / days
		if window.LatestObservationDay != nil {
			day, _ := time.Parse("2006-01-02", *window.LatestObservationDay)
			age := int64(asOf.Sub(day.AddDate(0, 0, 1)) / time.Second)
			window.AgeSeconds = &age
		}
		if len(values) == days {
			if *window.AgeSeconds > p.MaxAgeSeconds {
				window.Reason = "STALE"
			} else {
				sort.Slice(values, func(i, j int) bool { return values[i] < values[j] })
				median := values[len(values)/2]
				if len(values)%2 == 0 {
					lower := values[len(values)/2-1]
					median = lower + (median-lower)/2
				}
				window.Status = "AVAILABLE"
				window.Reason = "COMPLETE_FRESH_HISTORY"
				window.Median = &median
			}
		}
		evidence.Windows = append(evidence.Windows, window)
	}
	return evidence
}
