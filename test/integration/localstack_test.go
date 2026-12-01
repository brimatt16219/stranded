//go:build integration

// Package integration holds tests that need the LocalStack container from
// compose.yaml. Run them with: go test -tags integration ./test/integration
package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

const (
	endpoint = "http://127.0.0.1:4566"
	version  = "4.14.0"
)

// TestLocalStackStarts confirms ADR-0003: the pinned image runs without an
// auth token and offers the services it needs to offer for the demo.
func TestLocalStackStarts(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"/_localstack/health", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("LocalStack is not reachable; start it with docker compose up --wait: %v", err)
	}
	t.Cleanup(func() {
		if err := resp.Body.Close(); err != nil {
			t.Error(err)
		}
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("health status = %d, want 200", resp.StatusCode)
	}

	var health struct {
		Version  string            `json:"version"`
		Services map[string]string `json:"services"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&health); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(health.Version, version) {
		t.Errorf("version = %q, want %s", health.Version, version)
	}
	for _, service := range []string{"apigateway", "dynamodb", "iam", "kms", "lambda", "route53", "stepfunctions", "sts"} {
		if state := health.Services[service]; state != "available" && state != "running" {
			t.Errorf("service %s is %q, want available or running", service, state)
		}
	}
}
