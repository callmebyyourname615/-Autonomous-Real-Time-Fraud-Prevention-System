package observations

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"time"
)

func collectSenderFile(ctx context.Context, c *Configuration) error {
	return collectSenderFileAction(ctx, c, false)
}

func collectSenderWindowFile(ctx context.Context, c *Configuration) error {
	return collectSenderFileAction(ctx, c, true)
}

func collectSenderFileAction(ctx context.Context, c *Configuration, window bool) error {
	if os.Getenv("LMPS_OBSERVATION_DATABASE_URL") != "" || os.Getenv("LMPS_OBSERVATION_QUERY_DATABASE_URL") != "" {
		return failure("SENDER_CAPTURE_OWNER_CONNECTION_REQUIRED")
	}
	type input struct {
		b   []byte
		err error
	}
	read := make(chan input, 1)
	go func() { b, err := io.ReadAll(io.LimitReader(os.Stdin, 65537)); read <- input{b, err} }()
	var request input
	select {
	case request = <-read:
	case <-ctx.Done():
		return failure("SENDER_CAPTURE_CANCELLED")
	case <-time.After(5 * time.Second):
		return failure("SENDER_CAPTURE_INPUT_UNAVAILABLE")
	}
	if request.err != nil || len(request.b) > 65536 {
		return failure("INVALID_SENDER_CAPTURE_REQUEST")
	}
	startup, cancel := context.WithTimeout(ctx, 6*time.Second)
	pool, err := openPool(startup, c, true)
	cancel()
	if err != nil {
		return err
	}
	defer pool.Close()
	var capture SenderCapture
	if window {
		capture, err = CollectSenderWindow(ctx, pool, c, request.b)
	} else {
		capture, err = CollectSenderInput(ctx, pool, c, request.b)
	}
	if err != nil {
		return err
	}
	if json.NewEncoder(os.Stdout).Encode(capture) != nil {
		return failure("SENDER_CAPTURE_OUTPUT_UNAVAILABLE")
	}
	return nil
}
