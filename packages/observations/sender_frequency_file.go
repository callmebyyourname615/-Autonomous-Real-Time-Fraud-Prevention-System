package observations

import (
	"encoding/json"
	"io"
	"os"
	"time"
)

func senderFrequencyFile(c *Configuration) error {
	if os.Getenv("LMPS_OBSERVATION_ADMIN_DATABASE_URL") != "" || os.Getenv("LMPS_OBSERVATION_DATABASE_URL") != "" || os.Getenv("LMPS_OBSERVATION_QUERY_DATABASE_URL") != "" {
		return failure("SENDER_FREQUENCY_DATABASE_CREDENTIAL_FORBIDDEN")
	}
	data, err := privateFile(os.Getenv("LMPS_OBSERVATION_SOURCE_HISTORY_FILE"), 16*1024*1024)
	if err != nil {
		return failure("SENDER_FREQUENCY_PRIVATE_HISTORY_UNAVAILABLE")
	}
	var policy []byte
	if path := os.Getenv("LMPS_OBSERVATION_SENDER_POLICY_FILE"); path != "" {
		policy, err = privateFile(path, 65536)
		if err != nil {
			return failure("SENDER_FREQUENCY_PRIVATE_POLICY_UNAVAILABLE")
		}
	}
	// Bound stdin waiting as well as bytes; no DB connection is opened in this action.
	type input struct {
		data []byte
		err  error
	}
	read := make(chan input, 1)
	go func() { b, e := io.ReadAll(io.LimitReader(os.Stdin, 65537)); read <- input{b, e} }()
	var request input
	select {
	case request = <-read:
	case <-time.After(5 * time.Second):
		return failure("SENDER_FREQUENCY_INPUT_UNAVAILABLE")
	}
	if request.err != nil || len(request.data) > 65536 {
		return failure("INVALID_SENDER_FREQUENCY_QUERY")
	}
	var evidence []byte
	if path := os.Getenv("LMPS_OBSERVATION_SENDER_WINDOW_EVIDENCE_FILE"); path != "" {
		evidence, err = privateFile(path, 65536)
		if err != nil {
			return failure("SENDER_WINDOW_PRIVATE_EVIDENCE_UNAVAILABLE")
		}
	}
	r, err := EvaluateSenderFrequencyWithWindowEvidence(data, c, request.data, policy, evidence, time.Now().UTC())
	if err != nil {
		return err
	}
	if json.NewEncoder(os.Stdout).Encode(r) != nil {
		return failure("SENDER_FREQUENCY_OUTPUT_UNAVAILABLE")
	}
	return nil
}
