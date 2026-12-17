package main

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestTracePrivacyAndMetrics(t *testing.T) {
	var output bytes.Buffer
	stats := newTelemetry(slog.New(slog.NewJSONHandler(&output, nil)))
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/replay", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	handler := stats.wrap(mux)
	for i := 0; i < 2; i++ {
		request := httptest.NewRequest("GET", "/v1/replay?account=PRIVATE-SENTINEL", nil)
		request.Header.Set("Authorization", "PRIVATE-SENTINEL")
		request.Header.Set("X-Trace-ID", "PRIVATE-SENTINEL")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if len(response.Header().Get("X-Trace-ID")) < 26 ||
			response.Header().Get("X-Trace-ID") == response.Header().Get("X-Request-ID") {
			t.Fatal("missing independent opaque IDs")
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(output.String()), "\n") {
		var row map[string]any
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			t.Fatal(err)
		}
		if row["route"] != "GET /v1/replay" || row["status"] != float64(503) {
			t.Fatal(row)
		}
		allowed := map[string]bool{"time": true, "level": true, "msg": true,
			"trace_id": true, "request_id": true, "route": true, "method": true,
			"status": true, "latency_us": true}
		for key := range row {
			if !allowed[key] {
				t.Fatal("unexpected log field", key)
			}
		}
	}
	metrics := httptest.NewRecorder()
	stats.metrics(metrics, nil)
	if strings.Contains(output.String()+metrics.Body.String(), "PRIVATE-SENTINEL") ||
		!strings.Contains(metrics.Body.String(), `lmps_http_errors_total{route="GET /v1/replay"} 2`) ||
		!strings.Contains(metrics.Body.String(), `le="+Inf"} 2`) {
		t.Fatal("privacy or metric counts failed")
	}
}

func TestReadinessAndConcurrentMetrics(t *testing.T) {
	for _, tc := range []struct {
		rows []decision
		want int
	}{{nil, 503}, {[]decision{{}}, 204}} {
		response := httptest.NewRecorder()
		routes(tc.rows).ServeHTTP(response, httptest.NewRequest("GET", "/readyz", nil))
		if response.Code != tc.want {
			t.Fatal(response.Code)
		}
	}
	stats := newTelemetry(slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil)))
	handler := stats.wrap(http.NotFoundHandler())
	var workers sync.WaitGroup
	for i := 0; i < 100; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/private-account", nil))
			stats.metrics(httptest.NewRecorder(), nil)
		}()
	}
	workers.Wait()
	if stats.routes["unmatched"].requests != 100 {
		t.Fatal("lost concurrent request counts")
	}
}

func TestServerErrorsDoNotLogPeerControlledText(t *testing.T) {
	var output bytes.Buffer
	writer := serverErrorLog{slog.New(slog.NewJSONHandler(&output, nil))}
	data := []byte("untrusted certificate PRIVATE-SENTINEL")
	if n, err := writer.Write(data); err != nil || n != len(data) {
		t.Fatal("server diagnostic write failed")
	}
	if strings.Contains(output.String(), "PRIVATE-SENTINEL") || !strings.Contains(output.String(), "http_server_error") {
		t.Fatal("peer-controlled TLS diagnostics escaped the log allowlist")
	}
}
