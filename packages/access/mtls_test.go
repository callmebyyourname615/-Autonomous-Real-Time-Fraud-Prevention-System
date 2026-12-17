package access_test

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"lmps-secure/internal/testpki"
	"lmps-secure/packages/access"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"testing"
)

func TestRevocationScopeAndRotationOnExistingConnection(t *testing.T) {
	directory := t.TempDir()
	if err := testpki.Create(directory); err != nil {
		t.Fatal(err)
	}
	serverTLS, policy, err := access.LoadServer(filepath.Join(directory, "server-config.json"))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(policy.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}), "replay:read", "SIM-COHORT"))
	server.TLS = serverTLS
	server.StartTLS()
	defer server.Close()
	ca, err := os.ReadFile(filepath.Join(directory, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	clients := map[string]*http.Client{}
	identities := map[string]access.Principal{}
	fingerprints := map[string]string{}
	for _, name := range []string{"client", "rotated"} {
		pair, err := tls.LoadX509KeyPair(filepath.Join(directory, name+".crt"), filepath.Join(directory, name+".key"))
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		fingerprints[name] = access.Fingerprint(leaf)
		identities[fingerprints[name]] = access.Principal{Subject: "SIM-API", Member: "SIM-COHORT", Permissions: []string{"replay:read"}}
		transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13,
			RootCAs: pool, Certificates: []tls.Certificate{pair}}}
		defer transport.CloseIdleConnections()
		clients[name] = &http.Client{Transport: transport}
	}
	get := func(name string, want int) bool {
		t.Helper()
		request, err := http.NewRequest("GET", server.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("X-Member", "SIM-COHORT")
		reused := false
		request = request.WithContext(httptrace.WithClientTrace(request.Context(), &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused },
		}))
		response, err := clients[name].Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		if response.StatusCode != want {
			t.Fatalf("%s: got %d want %d", name, response.StatusCode, want)
		}
		return reused
	}
	get("client", 204)
	if err := policy.Replace(identities, []string{fingerprints["client"]}); err != nil {
		t.Fatal(err)
	}
	if !get("client", 403) {
		t.Fatal("revocation was not checked on the existing TLS connection")
	}
	get("rotated", 204)
	rotated := identities[fingerprints["rotated"]]
	rotated.Member = "SIM-OTHER"
	identities[fingerprints["rotated"]] = rotated
	if err := policy.Replace(identities, nil); err != nil {
		t.Fatal(err)
	}
	get("rotated", 403)
	rotated.Member, rotated.Permissions = "SIM-COHORT", []string{"metrics:read"}
	identities[fingerprints["rotated"]] = rotated
	if err := policy.Replace(identities, nil); err != nil {
		t.Fatal(err)
	}
	get("rotated", 403)
	request := httptest.NewRequest("GET", "/", nil)
	request.Header.Set("X-Member", "SIM-COHORT")
	response := httptest.NewRecorder()
	policy.Wrap(http.NotFoundHandler(), "replay:read", "SIM-COHORT").ServeHTTP(response, request)
	if response.Code != 401 {
		t.Fatal("header alone established an identity")
	}
	if err := policy.Replace(map[string]access.Principal{"invalid": rotated}, nil); err == nil {
		t.Fatal("invalid fingerprint accepted")
	}
}

func TestServerConfigurationFailsBeforeExpiredOrAmbiguousActivation(t *testing.T) {
	directory := t.TempDir()
	if err := testpki.Create(directory); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(directory, "server-config.json")
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var config map[string]any
	if err := json.Unmarshal(data, &config); err != nil {
		t.Fatal(err)
	}
	config["cert"], config["key"] = "expired.crt", "expired.key"
	expired, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range [][]byte{expired, append(append([]byte(nil), data...), []byte("{}")...)} {
		if err := os.WriteFile(file, invalid, 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := access.LoadServer(file); err == nil {
			t.Fatal("expired or ambiguous server configuration activated")
		}
	}
}
