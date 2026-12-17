// Package access authenticates synthetic service identities from verified mTLS certificates.
package access

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type Principal struct {
	Subject     string   `json:"subject"`
	Member      string   `json:"member"`
	Permissions []string `json:"permissions"`
}

type Policy struct {
	mu         sync.RWMutex
	identities map[string]Principal
	revoked    map[string]bool
}

func Fingerprint(cert *x509.Certificate) string {
	digest := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(digest[:])
}

// Replace atomically applies rotation and revocation, including to existing TLS connections.
func (p *Policy) Replace(identities map[string]Principal, revoked []string) error {
	copy := make(map[string]Principal, len(identities))
	for fingerprint, principal := range identities {
		digest, err := hex.DecodeString(fingerprint)
		if err != nil || len(digest) != sha256.Size || fingerprint != strings.ToLower(fingerprint) ||
			principal.Subject == "" || !strings.HasPrefix(principal.Member, "SIM-") {
			return errors.New("invalid synthetic service identity")
		}
		for _, permission := range principal.Permissions {
			if permission != "replay:read" && permission != "metrics:read" {
				return errors.New("unsupported service permission")
			}
		}
		principal.Permissions = append([]string(nil), principal.Permissions...)
		copy[fingerprint] = principal
	}
	deny := make(map[string]bool, len(revoked))
	for _, fingerprint := range revoked {
		digest, err := hex.DecodeString(fingerprint)
		if err != nil || len(digest) != sha256.Size {
			return errors.New("invalid revocation fingerprint")
		}
		deny[strings.ToLower(fingerprint)] = true
	}
	p.mu.Lock()
	p.identities, p.revoked = copy, deny
	p.mu.Unlock()
	return nil
}

func (p *Policy) Wrap(next http.Handler, permission, member string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "Authentication required", http.StatusUnauthorized)
			return
		}
		cert := r.TLS.PeerCertificates[0]
		fingerprint := Fingerprint(cert)
		p.mu.RLock()
		principal, known := p.identities[fingerprint]
		valid := known && !p.revoked[fingerprint] && principal.Member == member &&
			time.Now().Before(cert.NotAfter) && !time.Now().Before(cert.NotBefore)
		allowed := false
		if valid {
			for _, candidate := range principal.Permissions {
				allowed = allowed || candidate == permission
			}
		}
		p.mu.RUnlock()
		if !allowed {
			http.Error(w, "Access denied", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func LoadServer(path string) (*tls.Config, *Policy, error) {
	var config struct {
		Mode       string               `json:"mode"`
		CA         string               `json:"ca"`
		Cert       string               `json:"cert"`
		Key        string               `json:"key"`
		Identities map[string]Principal `json:"identities"`
		Revoked    []string             `json:"revoked"`
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()
	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil {
		return nil, nil, errors.New("invalid mTLS configuration")
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return nil, nil, errors.New("trailing data in mTLS configuration")
	}
	if config.Mode != "SYNTHETIC" || len(config.Identities) == 0 {
		return nil, nil, errors.New("mTLS configuration must declare synthetic identities")
	}
	resolve := func(name string) string {
		if filepath.IsAbs(name) {
			return name
		}
		return filepath.Join(filepath.Dir(path), name)
	}
	ca, err := os.ReadFile(resolve(config.CA))
	if err != nil {
		return nil, nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, nil, errors.New("invalid client CA")
	}
	pair, err := tls.LoadX509KeyPair(resolve(config.Cert), resolve(config.Key))
	if err != nil {
		return nil, nil, err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return nil, nil, errors.New("server certificate is not currently valid")
	}
	pair.Leaf = leaf
	policy := &Policy{}
	if err := policy.Replace(config.Identities, config.Revoked); err != nil {
		return nil, nil, err
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}, policy, nil
}
