package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"lmps-secure/packages/sandbox"
	"log"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type reconciliationConfiguration struct {
	PublicKey string   `json:"publicKey"`
	Members   []string `json:"members"`
}

type noticeConfiguration struct {
	URL         string `json:"url"`
	Certificate string `json:"certificate"`
	Members     map[string]struct {
		Actor      string `json:"actor"`
		PrivateKey string `json:"privateKey"`
	} `json:"members"`
}

type coreConfiguration struct {
	DispatchOperators map[string]struct {
		PublicKey   string `json:"publicKey"`
		DatabaseEnv string `json:"databaseEnv"`
	} `json:"dispatchOperators"`
	CaseNotifications *noticeConfiguration                   `json:"caseNotifications"`
	Policy            string                                 `json:"policy"`
	PolicySignature   string                                 `json:"policySignature"`
	PolicyKey         string                                 `json:"policyKey"`
	Reconcilers       map[string]reconciliationConfiguration `json:"reconcilers"`
	Operators         map[string]string                      `json:"operators"`
	Mode              string                                 `json:"mode"`
	Certificate       string                                 `json:"certificate"`
	PrivateKey        string                                 `json:"privateKey"`
	ResponseKey       string                                 `json:"responseKey"`
	Members           map[string]string                      `json:"members"`
	Profiles          map[string]int64                       `json:"profiles"`
	CoreURL           string                                 `json:"coreURL"`
	CoreCertificate   string                                 `json:"coreCertificate"`
}

func sandboxPoolConfig(dsn, user string) (*pgxpool.Config, error) {
	endpoint, err := url.Parse(dsn)
	if err != nil || (endpoint.Scheme != "postgresql" && endpoint.Scheme != "postgres") ||
		endpoint.Hostname() != "127.0.0.1" || endpoint.User.Username() != user || endpoint.Path != "/fraud_sandbox" {
		return nil, errors.New("core database must be the loopback fraud_sandbox database with the designated runtime user")
	}
	config, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, errors.New("invalid core database configuration")
	}
	c := config.ConnConfig
	if c.Host != "127.0.0.1" || c.User != user || c.Database != "fraud_sandbox" {
		return nil, errors.New("core database connection override rejected")
	}
	for _, fallback := range c.Fallbacks {
		if fallback.Host != "127.0.0.1" {
			return nil, errors.New("core database fallback must use loopback")
		}
	}
	config.MaxConns = 16
	c.ConnectTimeout = 3 * time.Second
	c.RuntimeParams["timezone"] = "UTC"
	return config, nil
}

func serveCore(configPath string) error {
	file, err := os.Open(configPath)
	if err != nil {
		return errors.New("cannot read core configuration")
	}
	defer file.Close()
	decoder := json.NewDecoder(io.LimitReader(file, 1<<20))
	decoder.DisallowUnknownFields()
	var config coreConfiguration
	if decoder.Decode(&config) != nil || decoder.Decode(&struct{}{}) != io.EOF ||
		config.Mode != "SYNTHETIC" || len(config.Members) == 0 || len(config.Profiles) == 0 {
		return errors.New("core configuration requires SYNTHETIC mode, members and profiles")
	}
	read := func(name string) ([]byte, error) {
		if name == "" {
			return nil, errors.New("core identity file is required")
		}
		if !filepath.IsAbs(name) {
			name = filepath.Join(filepath.Dir(configPath), name)
		}
		data, err := os.ReadFile(name)
		if err != nil {
			return nil, errors.New("cannot read core identity file")
		}
		return data, nil
	}
	keyDER := func(name string) ([]byte, error) {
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
	readPublic := func(path string) (*rsa.PublicKey, error) {
		der, err := keyDER(path)
		if err != nil {
			return nil, err
		}
		key, err := x509.ParsePKIXPublicKey(der)
		public, ok := key.(*rsa.PublicKey)
		if err != nil || !ok {
			return nil, errors.New("expected a PKIX RSA public key")
		}
		return public, nil
	}
	keys := make(map[string]*rsa.PublicKey, len(config.Members))
	for member, path := range config.Members {
		keys[member], err = readPublic(path)
		if err != nil {
			return err
		}
	}
	authorities := make(map[string]sandbox.ReconciliationActor, len(config.Reconcilers))
	for actor, entry := range config.Reconcilers {
		key, err := readPublic(entry.PublicKey)
		if err != nil {
			return err
		}
		authorities[actor] = sandbox.ReconciliationActor{Key: key, Members: entry.Members}
	}
	operators := make(map[string]*rsa.PublicKey, len(config.Operators))
	for actor, path := range config.Operators {
		operators[actor], err = readPublic(path)
		if err != nil {
			return err
		}
	}
	der, err := keyDER(config.ResponseKey)
	if err != nil {
		return err
	}
	key, err := x509.ParsePKCS8PrivateKey(der)
	signer, ok := key.(*rsa.PrivateKey)
	if err != nil || !ok {
		return errors.New("response identity must be a PKCS8 RSA private key")
	}
	der, err = keyDER(config.CoreCertificate)
	if err != nil {
		return err
	}
	coreCertificate, err := x509.ParseCertificate(der)
	if err != nil {
		return errors.New("invalid mock core certificate")
	}
	roots := x509.NewCertPool()
	roots.AddCert(coreCertificate)
	pin := sha256.Sum256(der)
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots},
	}}
	defer client.CloseIdleConnections()
	certPEM, err := read(config.Certificate)
	if err != nil {
		return err
	}
	privatePEM, err := read(config.PrivateKey)
	if err != nil {
		return err
	}
	certificate, err := tls.X509KeyPair(certPEM, privatePEM)
	if err != nil {
		return errors.New("invalid gateway TLS identity")
	}
	pool, err := openSandboxPool(os.Getenv("LMPS_SANDBOX_DATABASE_URL"), "lmps_core", "lmps_sandbox_writer")
	if err != nil {
		return err
	}
	defer pool.Close()
	publisher, err := openSandboxPool(os.Getenv("LMPS_SANDBOX_PUBLISHER_DATABASE_URL"), "lmps_publisher", "lmps_sandbox_publisher")
	if err != nil {
		return err
	}
	defer publisher.Close()
	sink, err := openSandboxPool(os.Getenv("LMPS_SANDBOX_SINK_DATABASE_URL"), "lmps_sink", "lmps_sandbox_sink")
	if err != nil {
		return err
	}
	defer sink.Close()
	reconciliation, err := openSandboxPool(os.Getenv("LMPS_SANDBOX_RECONCILER_DATABASE_URL"), "lmps_reconciler", "lmps_sandbox_reconciler")
	if err != nil {
		return err
	}
	defer reconciliation.Close()
	store := sandbox.NewStore(pool)
	guardContext, guardCancel := context.WithTimeout(context.Background(), 3*time.Second)
	var dispatchAllowed bool
	err = pool.QueryRow(guardContext, `SELECT dispatch_control.allowed('SIM-STARTUP','SIM-TRANSFER')`).Scan(&dispatchAllowed)
	guardCancel()
	if err != nil {
		return errors.New("core runtime requires the current durable dispatch-control migration")
	}
	store.DurableDispatch = true
	store.Policy = &sandbox.Policy{Version: "synthetic-off-v1"}
	if config.Policy != "" || config.PolicySignature != "" || config.PolicyKey != "" {
		body, err := read(config.Policy)
		if err != nil {
			return err
		}
		signature, err := read(config.PolicySignature)
		if err != nil {
			return err
		}
		der, err := keyDER(config.PolicyKey)
		if err != nil {
			return err
		}
		parsed, err := x509.ParsePKIXPublicKey(der)
		public, ok := parsed.(ed25519.PublicKey)
		if err != nil || !ok {
			return errors.New("policy identity must be an Ed25519 public key")
		}
		policy, err := sandbox.VerifyPolicy(body, signature, public, time.Now())
		if err != nil {
			return err
		}
		if len(policy.Members) != len(keys) {
			return errors.New("policy must cover exactly the registered members")
		}
		for member := range keys {
			if _, exists := policy.Members[member]; !exists {
				return errors.New("policy member coverage is incomplete")
			}
		}
		store.Policy = &policy
	}
	handler, err := sandbox.NewMockHandler(store, keys, config.Profiles, signer,
		config.CoreURL, hex.EncodeToString(pin[:]), client)
	if err != nil {
		return err
	}
	controls, err := sandbox.NewControlHandler(handler, sandbox.NewStore(reconciliation), authorities, operators)
	if err != nil {
		return err
	}
	if len(config.DispatchOperators) > 16 {
		return errors.New("too many synthetic dispatch operators")
	}
	dispatchKeys := map[string]*rsa.PublicKey{}
	for actor, identity := range config.DispatchOperators {
		if !regexp.MustCompile(`^LMPS_SANDBOX_DISPATCH_[A-Z0-9_]{1,80}_DATABASE_URL$`).MatchString(identity.DatabaseEnv) {
			return errors.New("dispatch requires a dedicated database environment binding")
		}
		endpoint, err := url.Parse(os.Getenv(identity.DatabaseEnv))
		if err != nil || endpoint.User == nil || !regexp.MustCompile(`^lmps_dispatch_[a-z0-9_]{1,48}$`).MatchString(endpoint.User.Username()) {
			return errors.New("dispatch requires a dedicated database login")
		}
		user := endpoint.User.Username()
		connection, err := sandboxPoolConfig(os.Getenv(identity.DatabaseEnv), user)
		if err != nil {
			return err
		}
		connection.MaxConns = 2
		pool, err := restrictedSandboxPool(connection, user, "lmps_dispatch_client")
		if err != nil {
			return err
		}
		defer pool.Close()
		key, err := readPublic(identity.PublicKey)
		if err != nil {
			return err
		}
		if err := controls.AddDispatchOperator(actor, sandbox.DispatchOperator{Key: key, Store: sandbox.NewStore(pool)}); err != nil {
			return err
		}
		dispatchKeys[actor] = key
	}
	var caseDelivery func(context.Context, sandbox.Notice) error
	if config.CaseNotifications != nil {
		noticeConfig := config.CaseNotifications
		if len(noticeConfig.Members) != len(keys) {
			return errors.New("case notification scope must cover registered members")
		}
		identities := map[string]sandbox.NoticeIdentity{}
		for member, identity := range noticeConfig.Members {
			if keys[member] == nil {
				return errors.New("unknown case notification member")
			}
			der, err := keyDER(identity.PrivateKey)
			if err != nil {
				return err
			}
			parsed, err := x509.ParsePKCS8PrivateKey(der)
			private, ok := parsed.(*rsa.PrivateKey)
			if err != nil || !ok {
				return errors.New("case notification key must be PKCS8 RSA")
			}
			if private.PublicKey.Equal(&signer.PublicKey) {
				return errors.New("case delivery requires a separate signing identity")
			}
			for _, memberKey := range keys {
				if private.PublicKey.Equal(memberKey) {
					return errors.New("case delivery cannot reuse a payment key")
				}
			}
			for _, authority := range authorities {
				if private.PublicKey.Equal(authority.Key) {
					return errors.New("case delivery cannot reuse a reconciliation key")
				}
			}
			for _, operator := range operators {
				if private.PublicKey.Equal(operator) {
					return errors.New("case delivery cannot reuse an operator key")
				}
			}
			for _, operator := range dispatchKeys {
				if private.PublicKey.Equal(operator) {
					return errors.New("case delivery cannot reuse a dispatch signing key")
				}
			}
			for _, existing := range identities {
				if existing.Actor == identity.Actor || private.PublicKey.Equal(&existing.Key.PublicKey) {
					return errors.New("case delivery members require separate identities")
				}
			}
			identities[member] = sandbox.NoticeIdentity{Actor: identity.Actor, Key: private}
		}
		der, err := keyDER(noticeConfig.Certificate)
		if err != nil {
			return err
		}
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			return errors.New("invalid case notification certificate")
		}
		roots := x509.NewCertPool()
		roots.AddCert(certificate)
		digest := sha256.Sum256(der)
		noticeClient := &http.Client{Timeout: time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}}}
		defer noticeClient.CloseIdleConnections()
		caseDelivery, err = sandbox.NewCaseDelivery(noticeConfig.URL, hex.EncodeToString(digest[:]), noticeClient, identities)
		if err != nil {
			return err
		}
	}
	mux := http.NewServeMux()
	mux.Handle("/sandbox/transfers", handler)
	mux.Handle("POST /sandbox/inquiry", controls)
	mux.Handle("POST /sandbox/reconcile", controls)
	mux.Handle("POST /sandbox/recovery", controls)
	mux.Handle("POST /sandbox/dispatch/command", controls)
	mux.Handle("POST /sandbox/dispatch/status", controls)
	stats := newTelemetry(slog.Default())
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		if !controls.AuthorizeMetrics(w, r) {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), time.Second)
		defer cancel()
		var output bytes.Buffer
		if store.WriteMetrics(ctx, &output) != nil {
			http.Error(w, "Core metrics unavailable", 503)
			return
		}
		stats.metrics(w, r)
		_, _ = w.Write(output.Bytes())
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), time.Second)
		defer cancel()
		if !handler.Ready(ctx) {
			http.Error(w, "Core dependency unavailable or draining", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	server := &http.Server{Addr: "127.0.0.1:18081", Handler: stats.wrap(mux),
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}},
		ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(serverErrorLog{slog.Default()}, "", 0)}
	stop, release := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer release()
	workerContext, stopWorker := context.WithCancel(context.Background())
	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		store.RunOutbox(workerContext, publisher, sink, caseDelivery)
	}()
	defer func() { stopWorker(); <-workerDone }()
	finished := make(chan struct{})
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		select {
		case <-stop.Done():
			handler.Drain()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if server.Shutdown(ctx) != nil {
				_ = server.Close()
			}
		case <-finished:
		}
	}()
	slog.Info("synthetic_payment_core_started", "address", server.Addr)
	err = server.ListenAndServeTLS("", "")
	close(finished)
	<-shutdownDone
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return errors.New("synthetic core listener failed")
}

func openSandboxPool(dsn, user, role string) (*pgxpool.Pool, error) {
	config, err := sandboxPoolConfig(dsn, user)
	if err != nil {
		return nil, err
	}
	return restrictedSandboxPool(config, user, role)
}

func restrictedSandboxPool(config *pgxpool.Config, user, role string) (*pgxpool.Pool, error) {
	pool, err := pgxpool.NewWithConfig(context.Background(), config)
	if err != nil {
		return nil, errors.New("cannot initialize synthetic runtime database pool")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var permitted bool
	err = pool.QueryRow(ctx, `SELECT current_user=$1 AND session_user=$1
  AND pg_has_role(current_user,$2,'USAGE')
  AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
  AND NOT EXISTS (SELECT 1 FROM pg_roles other WHERE other.rolname<>$1
   AND other.rolname<>$2 AND pg_has_role(current_user,other.oid,'MEMBER'))
  FROM pg_roles WHERE rolname=current_user`, user, role).Scan(&permitted)
	if err != nil || !permitted {
		pool.Close()
		return nil, errors.New("runtime requires available separate restricted sandbox logins and current migrations")
	}
	return pool, nil
}
