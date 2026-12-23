package observations

import (
	"io"
	"os"
	"time"
)

func prepareSenderPolicyFile(c *Configuration) error {
	if os.Getenv("LMPS_OBSERVATION_ADMIN_DATABASE_URL") != "" || os.Getenv("LMPS_OBSERVATION_DATABASE_URL") != "" || os.Getenv("LMPS_OBSERVATION_QUERY_DATABASE_URL") != "" {
		return failure("SENDER_POLICY_DATABASE_CREDENTIAL_FORBIDDEN")
	}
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
		return failure("SENDER_POLICY_INPUT_UNAVAILABLE")
	}
	if request.err != nil || len(request.data) > 65536 {
		return failure("INVALID_SENDER_POLICY_REQUEST")
	}
	data, err := PrepareSenderPolicy(c, request.data, time.Now().UTC())
	if err != nil {
		return err
	}
	if n, err := os.Stdout.Write(data); err != nil || n != len(data) {
		return failure("SENDER_POLICY_OUTPUT_UNAVAILABLE")
	}
	return nil
}
