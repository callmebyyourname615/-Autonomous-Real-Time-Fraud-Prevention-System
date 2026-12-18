package testpki

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func TestIssuedCertificatesBindToGeneratedAuthority(t *testing.T) {
	directory := t.TempDir()
	if err := Create(directory); err != nil {
		t.Fatal(err)
	}
	read := func(name string) *x509.Certificate {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(directory, name+".crt"))
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(data)
		if block == nil {
			t.Fatalf("missing certificate for %s", name)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	ca := read("ca")
	if len(ca.SubjectKeyId) == 0 {
		t.Fatal("generated authority has no subject key identifier")
	}
	for _, name := range []string{"server", "client", "rotated", "unknown", "expired"} {
		cert := read(name)
		if !bytes.Equal(cert.AuthorityKeyId, ca.SubjectKeyId) {
			t.Errorf("%s does not identify its generated signing authority", name)
		}
		if err := cert.CheckSignatureFrom(ca); err != nil {
			t.Errorf("%s has an invalid issuer signature: %v", name, err)
		}
	}
}
