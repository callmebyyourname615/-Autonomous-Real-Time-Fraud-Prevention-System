// Command sign handles local synthetic artifact signatures with Ed25519.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
)

func decodeFile(path string, size int) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(key) != size {
		return nil, errors.New("invalid signature format")
	}
	return key, nil
}

func writeNew(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	closeErr := file.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func keyDER(path, kind string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != kind || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("invalid PEM key format")
	}
	return block.Bytes, nil
}

func execute(mode, keyPath, publicPath, inputPath, signaturePath string) error {
	if mode == "keygen" {
		if keyPath == "" || publicPath == "" || keyPath == publicPath {
			return errors.New("keygen requires distinct private and public output paths")
		}
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		privateDER, err := x509.MarshalPKCS8PrivateKey(private)
		if err != nil {
			return err
		}
		publicDER, err := x509.MarshalPKIXPublicKey(public)
		if err != nil {
			return err
		}
		if err := writeNew(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER})); err != nil {
			return err
		}
		return writeNew(publicPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER}))
	}
	data, err := os.ReadFile(inputPath)
	if err != nil {
		return err
	}
	switch mode {
	case "sign":
		der, err := keyDER(keyPath, "PRIVATE KEY")
		if err != nil {
			return err
		}
		parsed, err := x509.ParsePKCS8PrivateKey(der)
		key, ok := parsed.(ed25519.PrivateKey)
		if err != nil || !ok {
			return errors.New("expected an Ed25519 private key")
		}
		signature := ed25519.Sign(key, data)
		return writeNew(signaturePath, []byte(base64.StdEncoding.EncodeToString(signature)+"\n"))
	case "verify":
		der, err := keyDER(publicPath, "PUBLIC KEY")
		if err != nil {
			return err
		}
		parsed, err := x509.ParsePKIXPublicKey(der)
		key, ok := parsed.(ed25519.PublicKey)
		if err != nil || !ok {
			return errors.New("expected an Ed25519 public key")
		}
		signature, err := decodeFile(signaturePath, ed25519.SignatureSize)
		if err != nil {
			return err
		}
		if !ed25519.Verify(key, data, signature) {
			return errors.New("artifact signature verification failed")
		}
		return nil
	default:
		return errors.New("mode must be keygen, sign or verify")
	}
}

func main() {
	mode := flag.String("mode", "verify", "keygen, sign or verify")
	key := flag.String("key", "", "private key file")
	public := flag.String("public", "", "trusted public key file")
	input := flag.String("input", "", "manifest to sign or verify")
	signature := flag.String("signature", "", "detached signature file")
	flag.Parse()
	if err := execute(*mode, *key, *public, *input, *signature); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
