// Package history reads the records of earlier blackout drills.
package history

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/brimatt16219/stranded/internal/rules"
)

// Dir is where drill reports are kept, next to the configuration file.
var Dir = filepath.Join(".ssc", "drills")

const maxRecord = 4 << 20

// Load returns the drills recorded for the repository of a configuration
// directory, and warnings about records that could not be read.
func Load(configDir string) (drills []rules.Drill, warnings []string, err error) {
	root, err := os.OpenRoot(configDir)
	if err != nil {
		return nil, nil, err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	names, err := fs.Glob(root.FS(), filepath.ToSlash(Dir)+"/*.json")
	if err != nil {
		return nil, nil, err
	}
	for _, name := range names {
		d, err := read(root.FS(), name)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("the drill record %s was ignored: %v", name, err))
			continue
		}
		drills = append(drills, d)
	}
	return drills, warnings, nil
}

func read(fsys fs.FS, name string) (d rules.Drill, err error) {
	f, err := fsys.Open(name)
	if err != nil {
		return d, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	data, err := io.ReadAll(io.LimitReader(f, maxRecord+1))
	if err != nil {
		return d, err
	}
	if len(data) > maxRecord {
		return d, fmt.Errorf("larger than %d bytes", maxRecord)
	}
	var record struct {
		Path     string    `json:"path"`
		Passed   *bool     `json:"passed"`
		Finished time.Time `json:"finished"`
	}
	if err := json.Unmarshal(data, &record); err != nil {
		return d, err
	}
	if record.Path == "" || record.Passed == nil || record.Finished.IsZero() {
		return d, errors.New("it has no path, result or time")
	}
	return rules.Drill{Path: record.Path, Passed: *record.Passed, Finished: record.Finished}, nil
}
