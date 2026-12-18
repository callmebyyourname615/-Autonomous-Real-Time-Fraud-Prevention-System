package sandbox

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestSignedPolicyBindingsAndStrictObjects(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	policy := Policy{Version: "SIM-POLICY-ONE", RulesVersion: "synthetic-points-v1", FeatureVersion: "synthetic-velocity-v1",
		ModelVersion: "synthetic-median-v1", IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour),
		Members: map[string]PolicyScope{"SIM-BANK-A": {Service: "SIM-TRANSFER", Mode: "SHADOW"}}}
	body, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(data []byte) []byte {
		return []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(private, data)) + "\n")
	}
	verified, err := VerifyPolicy(body, sign(body), public, now)
	if err != nil || verified.Digest == "" {
		t.Fatal("valid policy rejected", err)
	}
	if mode, err := verified.scope("SIM-BANK-A", "SIM-TRANSFER", now); err != nil || mode != "SHADOW" {
		t.Fatal("scope changed")
	}
	if _, err := verified.scope("SIM-BANK-B", "SIM-TRANSFER", now); err == nil {
		t.Fatal("cross-member policy accepted")
	}
	if _, err := verified.scope("SIM-BANK-A", "SIM-TRANSFER", policy.ExpiresAt); err == nil {
		t.Fatal("exact expiry accepted")
	}
	for _, candidate := range []string{
		strings.Replace(string(body), `"mode":"SHADOW"`, `"mode":"OFF","mode":"SHADOW"`, 1),
		strings.Replace(string(body), `"synthetic-velocity-v1"`, `"unknown-features"`, 1),
		strings.Replace(string(body), `"mode":"SHADOW"`, `"mode":"UNSAFE"`, 1),
		string(body) + ` {}`, `null`,
	} {
		if _, err := VerifyPolicy([]byte(candidate), sign([]byte(candidate)), public, now); err == nil {
			t.Fatal("invalid signed policy accepted")
		}
	}
	if _, err := VerifyPolicy(append(body, ' '), sign(body), public, now); err == nil {
		t.Fatal("tampered policy accepted")
	}
}
