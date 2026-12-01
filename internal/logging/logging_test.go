package logging

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

const canary = "canary-value"

func TestRedaction(t *testing.T) {
	tests := []struct {
		name string
		attr slog.Attr
		want bool // the value is hidden
	}{
		{"secret key", slog.String("aws_secret_access_key", canary), true},
		{"session token", slog.String("SessionToken", canary), true},
		{"header", slog.String("Authorization", canary), true},
		{"access key id", slog.String("access-key-id", canary), true},
		{"nested key", slog.Group("request", slog.String("password", canary)), true},
		{"sensitive group", slog.Group("credentials", slog.String("id", canary)), true},
		{"region", slog.String("region", canary), false},
		{"path name", slog.String("recovery_path", canary), false},
	}
	for _, format := range []string{"text", "json"} {
		for _, tt := range tests {
			t.Run(format+"/"+tt.name, func(t *testing.T) {
				var out bytes.Buffer
				logger, err := New(&out, "info", format)
				if err != nil {
					t.Fatal(err)
				}
				logger.Info("message", tt.attr)
				if hidden := !strings.Contains(out.String(), canary); hidden != tt.want {
					t.Errorf("hidden = %v, want %v: %s", hidden, tt.want, out.String())
				}
			})
		}
	}
}

func TestLevels(t *testing.T) {
	levels := map[string]slog.Level{
		"debug": slog.LevelDebug,
		"info":  slog.LevelInfo,
		"warn":  slog.LevelWarn,
		"error": slog.LevelError,
	}
	for name, level := range levels {
		t.Run(name, func(t *testing.T) {
			logger, err := New(&bytes.Buffer{}, name, "text")
			if err != nil {
				t.Fatal(err)
			}
			if !logger.Enabled(t.Context(), level) {
				t.Errorf("%s is not enabled", level)
			}
			if logger.Enabled(t.Context(), level-1) {
				t.Errorf("a level below %s is enabled", level)
			}
		})
	}
}

func TestInvalidOptions(t *testing.T) {
	for _, opts := range [][2]string{{"", "text"}, {"WARN", "text"}, {"info", ""}, {"info", "yaml"}} {
		if _, err := New(&bytes.Buffer{}, opts[0], opts[1]); err == nil {
			t.Errorf("New(%q, %q) succeeded, want an error", opts[0], opts[1])
		}
	}
}
