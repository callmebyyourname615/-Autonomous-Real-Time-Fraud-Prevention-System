package sandbox

import (
	"testing"
	"time"
)

func TestBusinessDateUsesVientianeMidnight(t *testing.T) {
	for _, example := range []struct{ instant, date string }{
		{"2026-12-17T16:59:59.999999999Z", "2026-12-17"},
		{"2026-12-17T17:00:00Z", "2026-12-18"},
		{"2026-12-18T00:00:00+07:00", "2026-12-18"},
		{"2026-12-17T12:00:00-05:00", "2026-12-18"},
		{"2026-12-31T17:00:00Z", "2027-01-01"},
		{"2028-02-28T17:00:00Z", "2028-02-29"},
		{"2028-02-29T17:00:00Z", "2028-03-01"},
	} {
		t.Run(example.instant, func(t *testing.T) {
			instant, err := time.Parse(time.RFC3339Nano, example.instant)
			if err != nil {
				t.Fatal(err)
			}
			if got := businessDate(instant); got != example.date {
				t.Fatalf("business date = %s, want %s", got, example.date)
			}
		})
	}
}

func TestRequestFreshnessClockJumpsAndOffsets(t *testing.T) {
	requested := time.Date(2026, 12, 17, 23, 59, 30, 0, businessZone)
	for _, shift := range []time.Duration{
		-requestClockSkew - time.Nanosecond, -requestClockSkew, -time.Minute,
		0, time.Minute, requestClockSkew, requestClockSkew + time.Nanosecond,
		-24 * time.Hour, 24 * time.Hour,
	} {
		t.Run(shift.String(), func(t *testing.T) {
			want := shift >= -requestClockSkew && shift <= requestClockSkew
			for _, instant := range []time.Time{requested, requested.UTC(), requested.In(time.FixedZone("other", -5*3600))} {
				if validRequestTime(instant, requested.Add(shift)) != want {
					t.Fatal("offset representation or clock jump changed freshness policy")
				}
			}
		})
	}
	if validRequestTime(time.Time{}, requested) || validRequestTime(requested, time.Time{}) || validRequestTime(time.Time{}, time.Time{}) {
		t.Fatal("missing clock or request timestamp accepted")
	}
}
