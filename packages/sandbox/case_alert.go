package sandbox

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

func RuntimeCaseAlertDelivery(config *NoticeConfiguration, read func(string) ([]byte, error), forbidden []*rsa.PublicKey) (CaseAlertDelivery, *http.Client, error) {
	if config == nil {
		return nil, nil, errors.New("case alert configuration required")
	}
	_, client, err := RuntimeCaseDelivery(config, read, forbidden, nil)
	if err != nil {
		return nil, nil, err
	}
	identities, err := noticeIdentities(config, read, forbidden, nil)
	if err != nil {
		client.CloseIdleConnections()
		return nil, nil, err
	}
	deliver := func(ctx context.Context, job AlertDelivery, lookup bool) AlertDeliveryResult {
		uncertain := AlertDeliveryResult{State: "UNKNOWN"}
		identity, ok := identities[job.Member]
		if !ok {
			return uncertain
		}
		path := "/api/sandbox/cases/alerts"
		envelope := map[string]any{"actor": identity.Actor, "requestedAt": time.Now().UTC(), "deliveryId": job.ID}
		if lookup {
			path += "/status"
			envelope["member"] = job.Member
		} else {
			envelope["destination"], envelope["alert"] = job.Destination, job.Alert
		}
		body, err := json.Marshal(envelope)
		if err != nil || len(body) > 8192 {
			return uncertain
		}
		digest := sha256.Sum256(body)
		signature, err := identity.Key.Sign(rand.Reader, digest[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256})
		if err != nil {
			return uncertain
		}
		request, err := http.NewRequestWithContext(ctx, "POST", strings.TrimRight(config.URL, "/")+path, bytes.NewReader(body))
		if err != nil {
			return uncertain
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-SIM-Signature", base64.StdEncoding.EncodeToString(signature))
		response, err := client.Do(request)
		if err != nil {
			return uncertain
		}
		defer response.Body.Close()
		raw, err := io.ReadAll(io.LimitReader(response.Body, 4097))
		if err != nil || len(raw) > 4096 {
			return uncertain
		}
		if response.StatusCode != http.StatusOK {
			var rejection struct {
				Code string `json:"code"`
			}
			if !lookup && decodeControl(raw, &rejection) == nil &&
				((response.StatusCode == 400 && rejection.Code == "INVALID_INPUT") ||
					(response.StatusCode == 401 && rejection.Code == "SIGNATURE_REQUIRED") ||
					(response.StatusCode == 403 && rejection.Code == "ACCESS_DENIED") ||
					(response.StatusCode == 409 && rejection.Code == "CONFLICT")) {
				return AlertDeliveryResult{State: "FAILED"}
			}
			return uncertain
		}
		var ack struct {
			Mode       string `json:"mode"`
			State      string `json:"state"`
			Member     string `json:"member"`
			EventID    string `json:"eventId"`
			DeliveryID string `json:"deliveryId"`
			CaseID     string `json:"caseId"`
		}
		if decodeControl(raw, &ack) != nil || ack.Mode != "SYNTHETIC" || ack.State != "DELIVERED" || ack.Member != job.Member ||
			ack.EventID != job.EventID || ack.DeliveryID != job.ID || !syntheticID.MatchString(ack.CaseID) {
			return uncertain // NOT_FOUND does not establish that a delayed original send cannot still arrive.
		}
		proof := sha256.Sum256(raw)
		hexProof := hex.EncodeToString(proof[:])
		return AlertDeliveryResult{State: "DELIVERED", Reference: &ack.CaseID, Proof: &hexProof}
	}
	return deliver, client, nil
}
