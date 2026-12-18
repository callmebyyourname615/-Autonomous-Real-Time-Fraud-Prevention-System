// Package testpki creates ephemeral certificates for isolated integration tests only.
package testpki

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"lmps-secure/packages/access"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

func Create(directory string) error {
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return err
	}
	if len(entries) != 0 {
		return errors.New("test PKI output directory must be empty")
	}
	serial := int64(1)
	now := time.Now()
	caPublic, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "SYNTHETIC TEST CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, caPublic, caKey)
	if err != nil {
		return err
	}
	ca, err = x509.ParseCertificate(caDER)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(directory, "ca.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0600); err != nil {
		return err
	}
	identities := map[string]access.Principal{}
	for _, name := range []string{"server", "client", "rotated", "unknown", "expired"} {
		serial++
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		cert := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "SIM-" + name},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(8 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		if name == "server" {
			cert.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			cert.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		} else if name == "expired" {
			cert.NotBefore, cert.NotAfter = now.Add(-2*time.Hour), now.Add(-time.Hour)
		}
		der, err := x509.CreateCertificate(rand.Reader, cert, ca, public, caKey)
		if err != nil {
			return err
		}
		privateDER, err := x509.MarshalPKCS8PrivateKey(private)
		if err != nil {
			return err
		}
		for suffix, block := range map[string]*pem.Block{
			".crt": {Type: "CERTIFICATE", Bytes: der}, ".key": {Type: "PRIVATE KEY", Bytes: privateDER},
		} {
			if err := os.WriteFile(filepath.Join(directory, name+suffix), pem.EncodeToMemory(block), 0600); err != nil {
				return err
			}
		}
		if name == "client" || name == "rotated" {
			parsed, err := x509.ParseCertificate(der)
			if err != nil {
				return err
			}
			identities[access.Fingerprint(parsed)] = access.Principal{Subject: "SIM-API", Member: "SIM-COHORT",
				Permissions: []string{"replay:read", "metrics:read"}}
		}
		if name != "server" {
			config := map[string]string{"mode": "SYNTHETIC", "ca": "ca.crt", "cert": name + ".crt", "key": name + ".key"}
			data, _ := json.MarshalIndent(config, "", "  ")
			if err := os.WriteFile(filepath.Join(directory, name+"-config.json"), data, 0600); err != nil {
				return err
			}
		}
	}
	config := map[string]any{"mode": "SYNTHETIC", "ca": "ca.crt", "cert": "server.crt", "key": "server.key", "identities": identities}
	data, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(directory, "server-config.json"), data, 0600)
}
