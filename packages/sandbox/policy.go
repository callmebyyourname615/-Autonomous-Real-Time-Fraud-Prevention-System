package sandbox

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"time"
)

type PolicyScope struct {
	Service string `json:"service"`
	Mode    string `json:"mode"`
}

// Policy is startup-loaded trusted configuration, never a payment request field.
type Policy struct {
	Version        string                 `json:"version"`
	RulesVersion   string                 `json:"rulesVersion"`
	FeatureVersion string                 `json:"featureVersion"`
	ModelVersion   string                 `json:"modelVersion"`
	IssuedAt       time.Time              `json:"issuedAt"`
	ExpiresAt      time.Time              `json:"expiresAt"`
	Members        map[string]PolicyScope `json:"members"`
	Digest         string                 `json:"-"`
}

func VerifyPolicy(body, signature []byte, key ed25519.PublicKey, now time.Time) (Policy, error) {
	var policy Policy
	sig, err := base64.StdEncoding.DecodeString(string(signature))
	if err != nil || len(body) > 65536 || len(signature) > 1024 || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, body, sig) ||
		decodeControl(body, &policy) != nil || !syntheticID.MatchString(policy.Version) ||
		policy.RulesVersion != "synthetic-points-v1" || policy.FeatureVersion != "synthetic-velocity-v1" ||
		policy.ModelVersion != "synthetic-median-v1" || policy.IssuedAt.IsZero() || policy.ExpiresAt.IsZero() ||
		now.Before(policy.IssuedAt) || !now.Before(policy.ExpiresAt) || len(policy.Members) == 0 {
		return Policy{}, errors.New("invalid, incompatible or expired signed synthetic policy")
	}
	for member, scope := range policy.Members {
		if !syntheticID.MatchString(member) || scope.Service != "SIM-TRANSFER" ||
			(scope.Mode != "OFF" && scope.Mode != "SHADOW" && scope.Mode != "ENFORCE") {
			return Policy{}, errors.New("invalid signed synthetic policy scope")
		}
	}
	digest := sha256.Sum256(body)
	policy.Digest = hex.EncodeToString(digest[:])
	return policy, nil
}

func (p *Policy) scope(member, service string, now time.Time) (string, error) {
	if p == nil {
		return "ENFORCE", nil // Legacy storage fixtures; the runtime explicitly supplies OFF when unconfigured.
	}
	if p.Members == nil && p.Version == "synthetic-off-v1" {
		return "OFF", nil
	}
	scope, exists := p.Members[member]
	if !exists || scope.Service != service || now.Before(p.IssuedAt) || !now.Before(p.ExpiresAt) {
		return "", errors.New("synthetic policy unavailable for this scope")
	}
	return scope.Mode, nil
}
