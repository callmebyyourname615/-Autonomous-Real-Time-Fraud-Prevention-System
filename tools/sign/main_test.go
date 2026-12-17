package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSignatureTamperAndRotation(t *testing.T) {
	dir := t.TempDir()
	key, public := filepath.Join(dir, "test.key"), filepath.Join(dir, "test.pub")
	otherKey, otherPublic := filepath.Join(dir, "other.key"), filepath.Join(dir, "other.pub")
	input, signature := filepath.Join(dir, "manifest.json"), filepath.Join(dir, "manifest.sig")
	if err := os.WriteFile(input, []byte(`{"mode":"SYNTHETIC"}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{{key, public}, {otherKey, otherPublic}} {
		if err := execute("keygen", pair[0], pair[1], "", ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := execute("keygen", key, public, "", ""); err == nil {
		t.Fatal("keygen overwrote an existing key")
	}
	if err := execute("sign", key, "", input, signature); err != nil {
		t.Fatal(err)
	}
	if err := execute("verify", "", public, input, signature); err != nil {
		t.Fatal(err)
	}
	if err := execute("verify", "", otherPublic, input, signature); err == nil {
		t.Fatal("accepted an untrusted signing key")
	}
	if err := os.WriteFile(input, []byte(`{"mode":"ENFORCE"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := execute("verify", "", public, input, signature); err == nil {
		t.Fatal("accepted changed content")
	}
	if err := os.WriteFile(signature, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := execute("verify", "", public, input, signature); err == nil {
		t.Fatal("accepted a malformed signature")
	}
}
