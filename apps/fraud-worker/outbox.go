package main

import (
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"lmps-secure/packages/sandbox"
)

type workerConfiguration struct {
	Mode              string                       `json:"mode"`
	Certificate       string                       `json:"certificate"`
	PrivateKey        string                       `json:"privateKey"`
	ForbiddenKeys     []string                     `json:"forbiddenKeys"`
	CaseNotifications *sandbox.NoticeConfiguration `json:"caseNotifications"`
}

func runOutbox(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return errors.New("cannot read worker configuration")
	}
	defer file.Close()
	var config workerConfiguration
	decoder := json.NewDecoder(io.LimitReader(file, 1<<20))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&config) != nil || decoder.Decode(&struct{}{}) != io.EOF || config.Mode != "SYNTHETIC" || config.CaseNotifications == nil || len(config.ForbiddenKeys) == 0 || len(config.ForbiddenKeys) > 256 {
		return errors.New("invalid synthetic worker configuration")
	}
	read := func(name string) ([]byte, error) {
		if name == "" {
			return nil, errors.New("worker identity required")
		}
		if !filepath.IsAbs(name) {
			name = filepath.Join(filepath.Dir(path), name)
		}
		file, err := os.Open(name)
		if err != nil {
			return nil, errors.New("worker identity unavailable")
		}
		defer file.Close()
		data, err := io.ReadAll(io.LimitReader(file, 65537))
		if err != nil || len(data) > 65536 {
			return nil, errors.New("worker identity unavailable")
		}
		return data, nil
	}
	var forbidden []*rsa.PublicKey
	for _, name := range config.ForbiddenKeys {
		data, err := read(name)
		if err != nil {
			return err
		}
		block, rest := pem.Decode(data)
		if block == nil || len(rest) != 0 {
			return errors.New("invalid worker forbidden public key")
		}
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		key, ok := parsed.(*rsa.PublicKey)
		if err != nil || !ok {
			return errors.New("invalid worker forbidden public key")
		}
		forbidden = append(forbidden, key)
	}
	deliver, client, err := sandbox.RuntimeCaseDelivery(config.CaseNotifications, read, forbidden, nil)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	certificatePEM, err := read(config.Certificate)
	if err != nil {
		return err
	}
	privatePEM, err := read(config.PrivateKey)
	if err != nil {
		return err
	}
	certificate, err := tls.X509KeyPair(certificatePEM, privatePEM)
	if err != nil {
		return errors.New("invalid worker TLS identity")
	}
	open := func(variable, user, role string) (*pgxpool.Pool, error) {
		config, err := sandbox.PoolConfig(os.Getenv(variable), user)
		if err != nil {
			return nil, err
		}
		config.MaxConns = 2
		return sandbox.RestrictedPool(config, user, role)
	}
	publisher, err := open("LMPS_SANDBOX_PUBLISHER_DATABASE_URL", "lmps_publisher", "lmps_sandbox_publisher")
	if err != nil {
		return err
	}
	defer publisher.Close()
	sink, err := open("LMPS_SANDBOX_SINK_DATABASE_URL", "lmps_sink", "lmps_sandbox_sink")
	if err != nil {
		return err
	}
	defer sink.Close()
	stop, release := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer release()
	// Recovered notices must not consume retries during a cold case-service boot.
	startup, cancelStartup := context.WithTimeout(stop, 30*time.Second)
	defer cancelStartup()
	for {
		request, _ := http.NewRequestWithContext(startup, "GET", strings.TrimRight(config.CaseNotifications.URL, "/")+"/api/readyz", nil)
		response, readyErr := client.Do(request)
		ready := readyErr == nil && response.StatusCode == http.StatusNoContent
		if response != nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
			response.Body.Close()
		}
		if ready {
			break
		}
		select {
		case <-startup.Done():
			return errors.New("case dependency unavailable during worker startup")
		case <-time.After(200 * time.Millisecond):
		}
	}
	workerContext, cancelWorker := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		sandbox.NewStore(publisher).RunOutbox(workerContext, publisher, sink, deliver)
	}()
	defer func() { cancelWorker(); <-done }()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), time.Second)
		defer cancel()
		if stop.Err() != nil || publisher.Ping(ctx) != nil || sink.Ping(ctx) != nil {
			http.Error(w, "Worker dependency unavailable or draining", 503)
			return
		}
		w.WriteHeader(204)
	})
	server := &http.Server{Addr: "127.0.0.1:18082", Handler: mux, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}}, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 8192, ErrorLog: log.New(io.Discard, "", 0)}
	finished := make(chan struct{})
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		select {
		case <-stop.Done():
			cancelWorker()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if server.Shutdown(ctx) != nil {
				_ = server.Close()
			}
		case <-finished:
		}
	}()
	slog.Info("synthetic_notification_worker_started", "address", server.Addr)
	err = server.ListenAndServeTLS("", "")
	close(finished)
	<-shutdownDone
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return errors.New("synthetic worker listener failed")
}
