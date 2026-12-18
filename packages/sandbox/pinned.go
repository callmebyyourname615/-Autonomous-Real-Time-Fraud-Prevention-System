package sandbox

import (
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"time"
)

func validRSAKey(key *rsa.PublicKey) bool {
	return key != nil && key.N != nil && key.N.BitLen() >= 2048 && key.N.BitLen() <= 8192 && key.E >= 3 && key.E%2 == 1
}
func pinnedLoopbackClient(coreURL, corePin string, client *http.Client) (*http.Client, error) {
	endpoint, err := url.Parse(coreURL)
	if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() != "127.0.0.1" || endpoint.Port() == "" ||
		(endpoint.Path != "" && endpoint.Path != "/") || endpoint.RawQuery != "" || endpoint.Fragment != "" || endpoint.User != nil {
		return nil, errors.New("mock core must be an HTTPS loopback test server")
	}
	if client == nil {
		return nil, errors.New("verified TLS client required")
	}
	transport, ok := client.Transport.(*http.Transport)
	if !ok || transport.TLSClientConfig == nil || transport.TLSClientConfig.InsecureSkipVerify || len(corePin) != 64 {
		return nil, errors.New("mock core requires verified, pinned TLS")
	}
	transport = transport.Clone()
	transport.TLSClientConfig = transport.TLSClientConfig.Clone()
	transport.TLSClientConfig.MinVersion = tls.VersionTLS13
	verify := transport.TLSClientConfig.VerifyConnection
	transport.TLSClientConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 {
			return errors.New("mock core has no verified TLS identity")
		}
		if verify != nil {
			if err := verify(state); err != nil {
				return err
			}
		}
		digest := sha256.Sum256(state.PeerCertificates[0].Raw)
		if hex.EncodeToString(digest[:]) != corePin {
			return errors.New("mock core identity mismatch")
		}
		return nil
	}
	copy := *client
	copy.Transport = transport
	copy.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if copy.Timeout == 0 {
		copy.Timeout = 2 * time.Second
	}
	return &copy, nil
}
