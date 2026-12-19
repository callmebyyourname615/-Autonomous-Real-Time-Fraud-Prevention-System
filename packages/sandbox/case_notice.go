package sandbox

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

type NoticeIdentity struct {
	Actor string
	Key   *rsa.PrivateKey
}

// NewCaseDelivery reuses the outbox lease/retry/quarantine protocol; it cannot dispatch payments.
func NewCaseDelivery(endpoint, pin string, client *http.Client, identities map[string]NoticeIdentity) (func(context.Context, Notice) error, error) {
	pinned, err := pinnedLoopbackClient(endpoint, pin, client)
	if err != nil {
		return nil, err
	}
	if len(identities) == 0 {
		return nil, errors.New("case notification identities required")
	}
	for member, identity := range identities {
		if !syntheticID.MatchString(member) || !syntheticID.MatchString(identity.Actor) || identity.Key == nil || !validRSAKey(&identity.Key.PublicKey) {
			return nil, errors.New("invalid case notification identity")
		}
	}
	return func(ctx context.Context, notice Notice) error {
		notice.Alert = nil // The case transport keeps its existing signed contract.
		if notice.Kind != "DECISION" && notice.State != "UNKNOWN" {
			return nil
		}
		if notice.State != "UNKNOWN" && notice.WouldAction != "BLOCK" && notice.WouldAction != "MONITOR" {
			return nil
		}
		identity, ok := identities[notice.Member]
		if !ok {
			return errors.New("case notification scope unavailable")
		}
		body, err := json.Marshal(struct {
			Actor       string    `json:"actor"`
			RequestedAt time.Time `json:"requestedAt"`
			Notice
		}{identity.Actor, time.Now().UTC(), notice})
		if err != nil {
			return err
		}
		digest := sha256.Sum256(body)
		signature, err := identity.Key.Sign(rand.Reader, digest[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256})
		if err != nil {
			return errors.New("case notification signer unavailable")
		}
		request, err := http.NewRequestWithContext(ctx, "POST", strings.TrimRight(endpoint, "/")+"/api/sandbox/cases/notices", bytes.NewReader(body))
		if err != nil {
			return err
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-SIM-Signature", base64.StdEncoding.EncodeToString(signature))
		response, err := pinned.Do(request)
		if err != nil {
			return errors.New("case notification transport unavailable")
		}
		defer response.Body.Close()
		data, err := io.ReadAll(io.LimitReader(response.Body, 4097))
		var ack struct {
			Mode      string `json:"mode"`
			EventID   string `json:"eventId"`
			RequestID string `json:"requestId"`
			Member    string `json:"member"`
			CaseID    string `json:"caseId"`
		}
		if err != nil || len(data) > 4096 || response.StatusCode != 200 || json.Unmarshal(data, &ack) != nil ||
			ack.Mode != "SYNTHETIC" || ack.EventID != notice.EventID || ack.RequestID != notice.RequestID || ack.Member != notice.Member || !syntheticID.MatchString(ack.CaseID) {
			return errors.New("case notification acknowledgment unavailable")
		}
		return nil
	}, nil
}
