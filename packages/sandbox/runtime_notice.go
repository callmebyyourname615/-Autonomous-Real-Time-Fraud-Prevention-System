package sandbox

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net/http"
	"time"
)

type NoticeConfiguration struct {
	URL         string `json:"url"`
	Certificate string `json:"certificate"`
	Members     map[string]struct {
		Actor      string `json:"actor"`
		PrivateKey string `json:"privateKey"`
	} `json:"members"`
}

// RuntimeCaseDelivery keeps identity separation identical in embedded and independent publishers.
func RuntimeCaseDelivery(config *NoticeConfiguration, read func(string) ([]byte, error), forbidden []*rsa.PublicKey, members map[string]*rsa.PublicKey) (func(context.Context, Notice) error, *http.Client, error) {
	if config == nil {
		return nil, nil, nil
	}
	identities, err := noticeIdentities(config, read, forbidden, members)
	if err != nil {
		return nil, nil, err
	}
	decode := func(name string) ([]byte, error) {
		data, err := read(name)
		if err != nil {
			return nil, err
		}
		block, rest := pem.Decode(data)
		if block == nil || len(rest) != 0 {
			return nil, errors.New("expected one PEM identity")
		}
		return block.Bytes, nil
	}
	der, err := decode(config.Certificate)
	if err != nil {
		return nil, nil, err
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, errors.New("invalid case notification certificate")
	}
	roots := x509.NewCertPool()
	roots.AddCert(certificate)
	digest := sha256.Sum256(der)
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}}}
	client, err = pinnedLoopbackClient(config.URL, hex.EncodeToString(digest[:]), client)
	if err != nil {
		return nil, nil, err
	}
	deliver, err := NewCaseDelivery(config.URL, hex.EncodeToString(digest[:]), client, identities)
	if err != nil {
		client.CloseIdleConnections()
		return nil, nil, err
	}
	return deliver, client, nil
}

func noticeIdentities(config *NoticeConfiguration, read func(string) ([]byte, error), forbidden []*rsa.PublicKey, members map[string]*rsa.PublicKey) (map[string]NoticeIdentity, error) {
	if len(config.Members) == 0 || len(config.Members) > 100 || (members != nil && len(config.Members) != len(members)) {
		return nil, errors.New("case notification scope must cover registered members")
	}
	decode := func(name string) ([]byte, error) {
		data, err := read(name)
		if err != nil {
			return nil, err
		}
		block, rest := pem.Decode(data)
		if block == nil || len(rest) != 0 {
			return nil, errors.New("expected one PEM identity")
		}
		return block.Bytes, nil
	}
	identities := map[string]NoticeIdentity{}
	for member, identity := range config.Members {
		if members != nil && members[member] == nil {
			return nil, errors.New("unknown case notification member")
		}
		der, err := decode(identity.PrivateKey)
		if err != nil {
			return nil, err
		}
		parsed, err := x509.ParsePKCS8PrivateKey(der)
		private, ok := parsed.(*rsa.PrivateKey)
		if err != nil || !ok {
			return nil, errors.New("case notification key must be PKCS8 RSA")
		}
		for _, key := range forbidden {
			if private.PublicKey.Equal(key) {
				return nil, errors.New("case delivery requires a separate signing identity")
			}
		}
		for _, existing := range identities {
			if existing.Actor == identity.Actor || private.PublicKey.Equal(&existing.Key.PublicKey) {
				return nil, errors.New("case delivery members require separate identities")
			}
		}
		identities[member] = NoticeIdentity{Actor: identity.Actor, Key: private}
	}
	return identities, nil
}
