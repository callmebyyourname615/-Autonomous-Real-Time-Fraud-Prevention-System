package sandbox

import (
	"time"
	_ "time/tzdata" // Keep the named business zone available on Windows and minimal images.
)

// shortcut: this two-minute fixture policy needs member approval before live use.
const requestClockSkew = 2 * time.Minute

var businessZone = func() *time.Location {
	zone, err := time.LoadLocation("Asia/Vientiane")
	if err != nil {
		panic(err)
	}
	return zone
}()

func businessDate(instant time.Time) string {
	return instant.In(businessZone).Format(time.DateOnly)
}

func validRequestTime(requested, now time.Time) bool {
	if requested.IsZero() || now.IsZero() {
		return false
	}
	skew := now.Sub(requested)
	return skew >= -requestClockSkew && skew <= requestClockSkew
}
