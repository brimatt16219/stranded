// Package logging builds the ssc logger. Values of attributes whose names
// suggest a credential are replaced before they are written.
package logging

import (
	"fmt"
	"io"
	"log/slog"
	"strings"
)

const redacted = "[redacted]"

// sensitive lists fragments of attribute names whose values are never logged.
// Names are compared in lower case with separators removed.
var sensitive = []string{
	"secret",
	"token",
	"password",
	"authorization",
	"credential",
	"accesskey",
	"privatekey",
}

// New returns a logger that writes to w. Level is debug, info, warn or error.
// Format is text or json.
func New(w io.Writer, level, format string) (*slog.Logger, error) {
	var lvl slog.Level
	switch level {
	case "debug":
		lvl = slog.LevelDebug
	case "info":
		lvl = slog.LevelInfo
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		return nil, fmt.Errorf("invalid log level %q: use debug, info, warn or error", level)
	}

	opts := &slog.HandlerOptions{Level: lvl, ReplaceAttr: redact}
	switch format {
	case "text":
		return slog.New(slog.NewTextHandler(w, opts)), nil
	case "json":
		return slog.New(slog.NewJSONHandler(w, opts)), nil
	default:
		return nil, fmt.Errorf("invalid log format %q: use text or json", format)
	}
}

// redact hides an attribute when its own name or any group it belongs to
// looks sensitive.
func redact(groups []string, attr slog.Attr) slog.Attr {
	if isSensitive(attr.Key) {
		return slog.String(attr.Key, redacted)
	}
	for _, group := range groups {
		if isSensitive(group) {
			return slog.String(attr.Key, redacted)
		}
	}
	return attr
}

func isSensitive(name string) bool {
	name = strings.NewReplacer("_", "", "-", "", ".", "").Replace(strings.ToLower(name))
	for _, fragment := range sensitive {
		if strings.Contains(name, fragment) {
			return true
		}
	}
	return false
}
