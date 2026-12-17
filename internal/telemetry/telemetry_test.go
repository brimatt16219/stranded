package telemetry

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"go.opentelemetry.io/otel"
)

func TestSetup(t *testing.T) {
	var received atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/traces" {
			received.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
	shutdown, err := Setup(t.Context(), "v")
	if err != nil {
		t.Fatal(err)
	}
	if err := shutdown(); err != nil || received.Load() != 0 {
		t.Errorf("without an endpoint: %v, %d requests", err, received.Load())
	}

	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", backend.URL)
	shutdown, err = Setup(t.Context(), "v")
	if err != nil {
		t.Fatal(err)
	}
	_, span := otel.Tracer("test").Start(t.Context(), "drill")
	span.End()
	if err := shutdown(); err != nil {
		t.Fatal(err)
	}
	if received.Load() == 0 {
		t.Error("no trace arrived at the backend")
	}
}
