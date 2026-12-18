package sandbox

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCaseDeliveryBoundary(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	notice := Notice{EventID: "SIM-ONE:decision", RequestID: "SIM-ONE", Member: "SIM-BANK-A", Kind: "DECISION", State: "READY", Action: "ALLOW", WouldAction: "BLOCK", KnownAt: time.Now().UTC()}
	ackMember, status, oversized, calls := notice.Member, 200, false, 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Path != "/api/sandbox/cases/notices" || r.Method != "POST" {
			t.Error("wrong case endpoint")
		}
		var body json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		digest := sha256.Sum256(body)
		signature, err := base64.StdEncoding.DecodeString(r.Header.Get("X-SIM-Signature"))
		if err != nil || rsa.VerifyPSS(&key.PublicKey, crypto.SHA256, digest[:], signature, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) != nil {
			t.Error("notice signature failed")
		}
		w.WriteHeader(status)
		if oversized {
			_, _ = w.Write([]byte(strings.Repeat("x", 4097)))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"mode": "SYNTHETIC", "eventId": notice.EventID, "requestId": notice.RequestID, "member": ackMember, "caseId": "SIM-CASE-ONE"})
	}))
	defer server.Close()
	digest := sha256.Sum256(server.Certificate().Raw)
	identities := map[string]NoticeIdentity{notice.Member: {Actor: "SIM-NOTICE-A", Key: key}}
	deliver, err := NewCaseDelivery(server.URL, hex.EncodeToString(digest[:]), server.Client(), identities)
	if err != nil {
		t.Fatal(err)
	}
	if err := deliver(context.Background(), notice); err != nil {
		t.Fatal(err)
	}
	for _, variant := range []string{"member", "status", "size", "scope", "cancel", "pin"} {
		t.Run(variant, func(t *testing.T) {
			ackMember, status, oversized = notice.Member, 200, false
			input, send, ctx := notice, deliver, context.Background()
			switch variant {
			case "member":
				ackMember = "SIM-BANK-B"
			case "status":
				status = 503
			case "size":
				oversized = true
			case "scope":
				input.Member = "SIM-BANK-B"
			case "cancel":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "pin":
				send, err = NewCaseDelivery(server.URL, strings.Repeat("0", 64), server.Client(), identities)
				if err != nil {
					t.Fatal(err)
				}
			}
			if send(ctx, input) == nil {
				t.Fatal("untrusted notice delivery accepted")
			}
		})
	}
	before := calls
	notice.WouldAction = "ALLOW"
	if deliver(context.Background(), notice) != nil || calls != before {
		t.Fatal("ordinary ALLOW created a case")
	}
	if _, err := NewCaseDelivery("https://example.com", strings.Repeat("0", 64), server.Client(), identities); err == nil {
		t.Fatal("remote case destination accepted")
	}
}
