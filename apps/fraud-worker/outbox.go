package main

import (
	"bytes"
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
	AlertDeliveries      bool                         `json:"alertDeliveries"`
	AlertDeliveryMembers []string                     `json:"alertDeliveryMembers"`
	BehaviorMembers      []string                     `json:"behaviorMembers"`
	BehaviorAnalysis     bool                         `json:"behaviorAnalysis"`
	Score100Alerts       bool                         `json:"score100Alerts"`
	Operators            map[string]string            `json:"operators"`
	Mode                 string                       `json:"mode"`
	Certificate          string                       `json:"certificate"`
	PrivateKey           string                       `json:"privateKey"`
	ForbiddenKeys        []string                     `json:"forbiddenKeys"`
	CaseNotifications    *sandbox.NoticeConfiguration `json:"caseNotifications"`
}

func runOutbox(path string, supervised bool) error {
	file, err := os.Open(path)
	if err != nil {
		return errors.New("cannot read worker configuration")
	}
	defer file.Close()
	var config workerConfiguration
	decoder := json.NewDecoder(io.LimitReader(file, 1<<20))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&config) != nil || decoder.Decode(&struct{}{}) != io.EOF || config.Mode != "SYNTHETIC" || (config.CaseNotifications == nil && !config.Score100Alerts && !config.BehaviorAnalysis) || len(config.ForbiddenKeys) == 0 || len(config.ForbiddenKeys) > 256 {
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
	operators := map[string]*rsa.PublicKey{}
	if len(config.Operators) > 16 {
		return errors.New("too many worker metrics operators")
	}
	for actor, name := range config.Operators {
		data, err := read(name)
		if err != nil {
			return err
		}
		block, rest := pem.Decode(data)
		if block == nil || len(rest) != 0 {
			return errors.New("invalid worker metrics key")
		}
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		key, ok := parsed.(*rsa.PublicKey)
		if err != nil || !ok || key.N.BitLen() < 2048 || key.N.BitLen() > 8192 {
			return errors.New("invalid worker metrics key")
		}
		found := false
		for _, other := range forbidden {
			if key.Equal(other) {
				found = true
			}
		}
		if !found {
			return errors.New("worker metrics identity must be excluded from notice signing")
		}
		operators[actor] = key
	}
	deliver, client, err := sandbox.RuntimeCaseDelivery(config.CaseNotifications, read, forbidden, nil)
	if err != nil {
		return err
	}
	if client != nil {
		defer client.CloseIdleConnections()
	}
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
	var deliverAlert sandbox.CaseAlertDelivery
	if config.AlertDeliveries {
		if !config.Score100Alerts || config.CaseNotifications == nil {
			return errors.New("alert deliveries require score100 and case transport configuration")
		}
		if len(config.AlertDeliveryMembers) != len(config.CaseNotifications.Members) {
			return errors.New("alert delivery scope must match case transport members")
		}
		for _, member := range config.AlertDeliveryMembers {
			if _, ok := config.CaseNotifications.Members[member]; !ok {
				return errors.New("alert delivery scope must match case transport members")
			}
		}
		var alertClient *http.Client
		deliverAlert, alertClient, err = sandbox.RuntimeCaseAlertDelivery(config.CaseNotifications, read, forbidden)
		if err != nil {
			return err
		}
		defer alertClient.CloseIdleConnections()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		err = sandbox.NewStore(publisher).CheckAlertDeliveryStorage(ctx, config.AlertDeliveryMembers)
		cancel()
		if err != nil {
			return err
		}
	}
	sink, err := open("LMPS_SANDBOX_SINK_DATABASE_URL", "lmps_sink", "lmps_sandbox_sink")
	if err != nil {
		return err
	}
	defer sink.Close()
	var analytics *pgxpool.Pool
	if config.BehaviorAnalysis {
		analytics, err = open("LMPS_SANDBOX_ANALYTICS_DATABASE_URL", "lmps_analytics", "lmps_analytics_client")
		if err != nil {
			return err
		}
		defer analytics.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		err = sandbox.NewStore(analytics).CheckAnalysisStorage(ctx, config.BehaviorMembers)
		cancel()
		if err != nil {
			return errors.New("behavior worker requires an authorized unexpired analysis scope")
		}
	}
	guard, cancelGuard := context.WithTimeout(context.Background(), 3*time.Second)
	var alertsExist bool
	err = publisher.QueryRow(guard, `SELECT to_regclass('sandbox.score100_alerts') IS NOT NULL`).Scan(&alertsExist)
	if err == nil && alertsExist && !config.Score100Alerts {
		var retained bool
		err = publisher.QueryRow(guard, `SELECT EXISTS(SELECT 1 FROM sandbox.score100_alerts)`).Scan(&retained)
		if err == nil && retained {
			err = errors.New("retained score100 alerts require an alert-aware worker")
		}
	}
	if err == nil && config.Score100Alerts {
		var allowed bool
		err = sink.QueryRow(guard, `SELECT has_function_privilege(current_user,
		 'sandbox.receive_score100_alert(text,jsonb,text)','EXECUTE')`).Scan(&allowed)
		if err == nil && (!alertsExist || !allowed) {
			err = errors.New("score100 worker requires the alert migration and receipt permission")
		}
	}
	cancelGuard()
	if err != nil {
		return errors.New("score100 worker storage unavailable or incompatible")
	}
	stop, release := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer release()
	if supervised {
		go func() { _, _ = io.Copy(io.Discard, os.Stdin); release() }()
	}
	probeClient := http.Client{}
	if client != nil {
		probeClient = *client
	}
	probeClient.Timeout = 3 * time.Second
	casePathReady := func(ctx context.Context, path string) bool {
		if config.CaseNotifications == nil {
			return true
		}
		request, err := http.NewRequestWithContext(ctx, "GET", strings.TrimRight(config.CaseNotifications.URL, "/")+path, nil)
		if err != nil {
			return false
		}
		response, err := probeClient.Do(request)
		if err != nil {
			return false
		}
		defer response.Body.Close()
		_, err = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return err == nil && response.StatusCode == http.StatusNoContent
	}
	caseReady := func(ctx context.Context) bool {
		return casePathReady(ctx, "/api/readyz") && (!config.AlertDeliveries || casePathReady(ctx, "/api/sandbox/cases/alerts/readyz"))
	}
	alertReady := func(ctx context.Context) bool {
		if !config.Score100Alerts {
			return true
		}
		var sourceAllowed, receiptAllowed bool
		sourceErr := publisher.QueryRow(ctx, `SELECT has_table_privilege(current_user,'sandbox.score100_alerts','SELECT')
		 AND has_table_privilege(current_user,'sandbox.score100_alert_receipts','SELECT')`).Scan(&sourceAllowed)
		receiptErr := sink.QueryRow(ctx, `SELECT has_function_privilege(current_user,
		 'sandbox.receive_score100_alert(text,jsonb,text)','EXECUTE')`).Scan(&receiptAllowed)
		return sourceErr == nil && receiptErr == nil && sourceAllowed && receiptAllowed
	}
	// Recovered notices must not consume retries during a cold case-service boot.
	startup, cancelStartup := context.WithTimeout(stop, 30*time.Second)
	defer cancelStartup()
	for !caseReady(startup) {
		select {
		case <-startup.Done():
			return errors.New("case dependency unavailable during worker startup")
		case <-time.After(200 * time.Millisecond):
		}
	}
	workerContext, cancelWorker := context.WithCancel(context.Background())
	store := sandbox.NewStore(publisher)
	store.Score100Alerts = config.Score100Alerts
	store.AlertDeliveries = config.AlertDeliveries
	done := make(chan struct{})
	analysisDone := make(chan struct{})
	alertDone := make(chan struct{})
	if config.AlertDeliveries {
		go func() { defer close(alertDone); store.RunAlertDeliveries(workerContext, deliverAlert) }()
	} else {
		close(alertDone)
	}
	if analytics != nil {
		analysisStore := store
		analysisStore.Pool = analytics
		go func() { defer close(analysisDone); analysisStore.RunAnalysis(workerContext) }()
	} else {
		close(analysisDone)
	}
	go func() {
		defer close(done)
		store.RunOutbox(workerContext, publisher, sink, deliver)
	}()
	defer func() { cancelWorker(); <-done; <-analysisDone; <-alertDone }()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
		defer cancel()
		if config.AlertDeliveries && store.CheckAlertDeliveryStorage(ctx, config.AlertDeliveryMembers) != nil {
			http.Error(w, "Alert delivery dependency unavailable or expired", 503)
			return
		}
		if analytics != nil {
			if sandbox.NewStore(analytics).CheckAnalysisStorage(ctx, config.BehaviorMembers) != nil {
				http.Error(w, "Analysis dependency unavailable or expired", 503)
				return
			}
		}
		var publishAllowed, receiveAllowed bool
		publishErr := publisher.QueryRow(ctx, `SELECT has_column_privilege(current_user,'sandbox.mock_outbox','published_at','UPDATE') AND has_table_privilege(current_user,'sandbox.mock_outbox','SELECT')`).Scan(&publishAllowed)
		receiveErr := sink.QueryRow(ctx, `SELECT has_column_privilege(current_user,'sandbox.mock_notifications','consumer','INSERT') AND has_table_privilege(current_user,'sandbox.mock_notifications','SELECT')`).Scan(&receiveAllowed)
		_, publishReadErr := publisher.Exec(ctx, "SELECT event_id FROM sandbox.mock_outbox LIMIT 0")
		_, receiveReadErr := sink.Exec(ctx, "SELECT event_id FROM sandbox.mock_notifications LIMIT 0")
		if stop.Err() != nil || publishErr != nil || receiveErr != nil || publishReadErr != nil || receiveReadErr != nil || !publishAllowed || !receiveAllowed || !alertReady(ctx) || !caseReady(ctx) {
			http.Error(w, "Worker dependency unavailable or draining", 503)
			return
		}
		w.WriteHeader(204)
	})
	metricAdmission := make(chan struct{}, 1)
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		if !sandbox.AuthorizeMetrics(w, r, operators, time.Now()) {
			return
		}
		select {
		case metricAdmission <- struct{}{}:
			defer func() { <-metricAdmission }()
		default:
			http.Error(w, "Worker metrics unavailable", 503)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), time.Second)
		defer cancel()
		var output bytes.Buffer
		if store.WriteOutboxMetrics(ctx, &output) != nil {
			http.Error(w, "Worker metrics unavailable", 503)
			return
		}
		if analytics != nil {
			analysisStore := store
			analysisStore.Pool = analytics
			if analysisStore.WriteAnalysisMetrics(ctx, &output) != nil {
				http.Error(w, "Worker analysis metrics unavailable", 503)
				return
			}
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = w.Write(output.Bytes())
	})
	server := &http.Server{Addr: "127.0.0.1:18082", Handler: mux, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}}, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 3 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 8192, ErrorLog: log.New(io.Discard, "", 0)}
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
