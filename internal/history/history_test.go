package history

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	if drills, warnings, err := Load(dir); err != nil || len(drills)+len(warnings) != 0 {
		t.Errorf("empty: %v, %v, %v", drills, warnings, err)
	}
	if err := os.MkdirAll(filepath.Join(dir, Dir), 0o700); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"a.json":   `{"path":"p","passed":true,"finished":"2026-12-01T10:00:00Z","more":1}`,
		"b.json":   `{"path":"p","passed":false,"finished":"2026-12-02T10:00:00Z"}`,
		"bad.json": `{`,
		"no.json":  `{"path":"p","finished":"2026-12-02T10:00:00Z"}`,
		"x.txt":    `not a record`,
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, Dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	drills, warnings, err := Load(dir)
	if err != nil || len(drills) != 2 || len(warnings) != 2 {
		t.Fatalf("drills %v, warnings %q, error %v", drills, warnings, err)
	}
	if !drills[0].Passed || drills[1].Passed || drills[0].Path != "p" || drills[0].Finished.Day() != 1 {
		t.Errorf("drills = %+v", drills)
	}
	if _, _, err := Load(filepath.Join(dir, "none")); err == nil {
		t.Error("a missing directory was accepted")
	}
}
