package main

import (
	"crypto/rand"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"
)

var durationBuckets = [...]float64{0.001, 0.005, 0.015, 0.025, 0.1, 1}

type httpCounts struct {
	requests uint64
	errors   uint64
	buckets  [len(durationBuckets)]uint64
	seconds  float64
}

type telemetry struct {
	mu     sync.Mutex
	routes map[string]*httpCounts
	logger *slog.Logger
}

type serverErrorLog struct{ logger *slog.Logger }

func (l serverErrorLog) Write(data []byte) (int, error) {
	// TLS errors can include peer-controlled certificate details.
	l.logger.Warn("http_server_error")
	return len(data), nil
}

func newTelemetry(logger *slog.Logger) *telemetry {
	return &telemetry{logger: logger, routes: map[string]*httpCounts{}}
}

type responseStatus struct {
	http.ResponseWriter
	status int
}

func (w *responseStatus) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
		w.ResponseWriter.WriteHeader(status)
	}
}

func (w *responseStatus) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(body)
}

func (w *responseStatus) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (t *telemetry) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		traceID, requestID := rand.Text(), rand.Text()
		w.Header().Set("X-Trace-ID", traceID)
		w.Header().Set("X-Request-ID", requestID)
		response := &responseStatus{ResponseWriter: w}
		next.ServeHTTP(response, r)
		if response.status == 0 {
			response.status = http.StatusOK
		}
		// Route labels come only from registered patterns, never raw URLs or IDs.
		route := "unmatched"
		switch r.Pattern {
		case "GET /healthz", "GET /readyz", "GET /metrics", "GET /v1/replay", "/sandbox/transfers", "POST /sandbox/alerts", "POST /sandbox/alerts/deliveries", "POST /sandbox/inquiry", "POST /sandbox/reconcile", "POST /sandbox/recovery", "POST /sandbox/dispatch/command", "POST /sandbox/dispatch/status":
			route = r.Pattern
		}
		method := "OTHER"
		if r.Method == http.MethodGet || r.Method == http.MethodPost {
			method = r.Method
		}
		elapsed := time.Since(start)
		t.mu.Lock()
		counts := t.routes[route]
		if counts == nil {
			counts = &httpCounts{}
			t.routes[route] = counts
		}
		counts.requests++
		if response.status >= 500 {
			counts.errors++
		}
		counts.seconds += elapsed.Seconds()
		for i, bound := range durationBuckets {
			if elapsed.Seconds() <= bound {
				counts.buckets[i]++
			}
		}
		t.mu.Unlock()
		t.logger.Info("http_request", "trace_id", traceID, "request_id", requestID,
			"route", route, "method", method, "status", response.status,
			"latency_us", elapsed.Microseconds())
	})
}

func (t *telemetry) metrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	t.mu.Lock()
	defer t.mu.Unlock()
	fmt.Fprintln(w, "# TYPE lmps_http_requests_total counter")
	fmt.Fprintln(w, "# TYPE lmps_http_errors_total counter")
	fmt.Fprintln(w, "# TYPE lmps_http_request_duration_seconds histogram")
	for route, c := range t.routes {
		fmt.Fprintf(w, "lmps_http_requests_total{route=%q} %d\n", route, c.requests)
		fmt.Fprintf(w, "lmps_http_errors_total{route=%q} %d\n", route, c.errors)
		for i, bound := range durationBuckets {
			fmt.Fprintf(w, "lmps_http_request_duration_seconds_bucket{route=%q,le=%q} %d\n",
				route, fmt.Sprint(bound), c.buckets[i])
		}
		fmt.Fprintf(w, "lmps_http_request_duration_seconds_bucket{route=%q,le=\"+Inf\"} %d\n", route, c.requests)
		fmt.Fprintf(w, "lmps_http_request_duration_seconds_count{route=%q} %d\n", route, c.requests)
		fmt.Fprintf(w, "lmps_http_request_duration_seconds_sum{route=%q} %g\n", route, c.seconds)
	}
}
