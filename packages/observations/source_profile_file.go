package observations

import (
	"encoding/json"
	"os"
	"time"
)

func loadQRSchemes(c *Configuration, now time.Time) (*QRSchemes, error) {
	path := os.Getenv("LMPS_OBSERVATION_QR_SCHEMES_FILE")
	if path == "" {
		return nil, nil
	}
	data, err := privateFile(path, 65536)
	if err != nil {
		return nil, failure("QR_SCHEME_FILE_UNAVAILABLE")
	}
	return ParseQRSchemes(data, c, now)
}

func profileSourceFile(c *Configuration) error {
	// Offline profiling must not accidentally inherit a live database credential.
	if os.Getenv("LMPS_OBSERVATION_ADMIN_DATABASE_URL") != "" || os.Getenv("LMPS_OBSERVATION_DATABASE_URL") != "" {
		return failure("SOURCE_PROFILE_DATABASE_CREDENTIAL_FORBIDDEN")
	}
	now := time.Now().UTC()
	mapping, err := loadSourceMapping(os.Getenv("LMPS_OBSERVATION_MAPPING_FILE"), c, now)
	if err != nil {
		return err
	}
	schemes, err := loadQRSchemes(c, now)
	if err != nil {
		return err
	}
	data, err := privateFile(os.Getenv("LMPS_OBSERVATION_SOURCE_HISTORY_FILE"), 16*1024*1024)
	if err != nil {
		return failure("SOURCE_PROFILE_PRIVATE_FILE_UNAVAILABLE")
	}
	r, err := ProfileSourceHistory(data, c, mapping, schemes, now)
	if err != nil {
		return err
	}
	if json.NewEncoder(os.Stdout).Encode(r) != nil {
		return failure("SOURCE_PROFILE_REPORT_UNAVAILABLE")
	}
	return nil
}
