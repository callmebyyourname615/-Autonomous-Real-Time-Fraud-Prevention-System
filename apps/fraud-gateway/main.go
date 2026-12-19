// Command fraud-gateway exposes read-only results for a local synthetic replay.
package main

import (
	"encoding/json"
	"flag"
	"lmps-secure/packages/access"
	"lmps-secure/packages/contracts"
	"lmps-secure/packages/detection"
	"log"
	"log/slog"
	"net/http"
	"os"
	"time"
)

type decision = detection.Decision

func assess(o contracts.Observation) decision {
	return detection.Assess(o)
}

func routes(rows []decision) http.Handler {
	return routesWithAccess(rows, nil)
}

func routesWithAccess(rows []decision, policy *access.Policy) http.Handler {
	mux := http.NewServeMux()
	stats := newTelemetry(slog.Default())
	protect := func(handler http.HandlerFunc, permission string) http.Handler {
		if policy == nil {
			return handler
		}
		return policy.Wrap(handler, permission, "SIM-COHORT")
	}
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.Handle("GET /readyz", protect(func(w http.ResponseWriter, r *http.Request) {
		if len(rows) == 0 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}, "replay:read"))
	mux.Handle("GET /metrics", protect(stats.metrics, "metrics:read"))
	mux.Handle("GET /v1/replay", protect(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(rows)
	}, "replay:read"))
	return stats.wrap(mux)
}

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey {
				return slog.Time(a.Key, a.Value.Time().UTC())
			}
			return a
		},
	})))
	if environment := os.Getenv("LMPS_ENV"); environment != "" && environment != "local" && environment != "ci" {
		log.Fatal("Only local and CI synthetic environments are supported")
	}
	coreConfig := flag.String("core-config", "", "run the synthetic payment core using this configuration")
	supervised := flag.Bool("supervised-stdin", false, "drain the owned core when its supervisor closes stdin")
	flag.Parse()
	if *coreConfig != "" {
		if err := serveCore(*coreConfig, *supervised); err != nil {
			log.Fatal(err)
		}
		return
	}
	data, err := os.ReadFile("artifacts/features.json")
	if err != nil {
		log.Fatal(err)
	}
	var input []contracts.Observation
	if err := json.Unmarshal(data, &input); err != nil {
		log.Fatal(err)
	}
	if len(input) == 0 {
		log.Fatal("empty replay")
	}
	rows := make([]decision, 0, len(input))
	for _, o := range input {
		if o.Median <= 0 || o.Amount <= 0 || o.Attempts < 1 {
			log.Fatal("invalid features")
		}
		rows = append(rows, assess(o))
	}
	s := http.Server{Addr: "127.0.0.1:18080", Handler: routes(rows), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second,
		MaxHeaderBytes: 16 << 10, ErrorLog: log.New(serverErrorLog{slog.Default()}, "", 0)}
	if config := os.Getenv("LMPS_GATEWAY_TLS_CONFIG"); config != "" {
		var policy *access.Policy
		s.TLSConfig, policy, err = access.LoadServer(config)
		if err != nil {
			log.Fatal(err)
		}
		if expiry := s.TLSConfig.Certificates[0].Leaf.NotAfter; time.Until(expiry) < 24*time.Hour {
			slog.Warn("tls_certificate_expiring", "expires_at", expiry.UTC())
		}
		s.Handler = routesWithAccess(rows, policy)
		slog.Info("gateway_started", "mode", "SYNTHETIC_MTLS", "address", s.Addr)
		log.Fatal(s.ListenAndServeTLS("", ""))
	}
	slog.Info("gateway_started", "mode", "SYNTHETIC", "address", s.Addr)
	log.Fatal(s.ListenAndServe())
}
