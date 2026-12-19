package main

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"lmps-secure/packages/sandbox"
	"os"
	"time"
)

func ruleFile(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("candidate file unavailable")
	}
	defer file.Close()
	body, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(body) == 0 || int64(len(body)) > limit {
		return nil, errors.New("candidate file invalid or oversized")
	}
	return body, nil
}

func replayRules(rules, signature, public string) error {
	body, err := ruleFile(rules, 65536)
	if err != nil {
		return err
	}
	sig, err := ruleFile(signature, 1024)
	if err != nil {
		return err
	}
	key, err := ruleFile(public, 16384)
	if err != nil {
		return err
	}
	block, rest := pem.Decode(key)
	if block == nil || block.Type != "PUBLIC KEY" || len(rest) != 0 {
		return errors.New("invalid candidate public key")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	ed, ok := parsed.(ed25519.PublicKey)
	if err != nil || !ok {
		return errors.New("candidate public key must be Ed25519")
	}
	now := time.Now().UTC()
	catalog, err := sandbox.VerifyRules(body, sig, ed, now)
	if err != nil {
		return err
	}
	input, err := io.ReadAll(io.LimitReader(os.Stdin, (1<<20)+1))
	if err != nil {
		return errors.New("candidate replay input unavailable")
	}
	result, err := catalog.EvaluateBatch(input, now)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}
