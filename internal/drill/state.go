package drill

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/brimatt16219/stranded/internal/awsid"
)

// State says what a drill has changed. It is written before the change.
type State struct {
	Path          string    `json:"path"`
	Account       string    `json:"account"`
	Endpoint      string    `json:"endpoint,omitempty"`
	Region        string    `json:"region"`
	Roles         []string  `json:"roles"`
	Policy        string    `json:"policy"`
	FISTemplate   string    `json:"fisTemplate,omitempty"`
	FISExperiment string    `json:"fisExperiment,omitempty"`
	Started       time.Time `json:"started"`
}

// ErrNoState means that no drill is waiting for cleanup.
var ErrNoState = errors.New("no drill needs cleanup")

// StateFile keeps the state of the drill that is running.
type StateFile struct{ path string }

// NewStateFile returns the state file of a configuration directory.
func NewStateFile(configDir string) *StateFile {
	return &StateFile{filepath.Join(configDir, ".ssc", "drill-state.json")}
}

// Path returns where the state is.
func (f *StateFile) Path() string { return f.path }

// Load returns the state, or ErrNoState.
func (f *StateFile) Load() (*State, error) {
	data, err := os.ReadFile(f.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNoState
	}
	if err != nil {
		return nil, err
	}
	s := &State{}
	if err := json.Unmarshal(data, s); err != nil || !s.valid() {
		return nil, fmt.Errorf("%s is damaged: remove the policy %s from the recovery roles with ssc drill cleanup --role, then delete the file", f.path, PolicyName)
	}
	return s, nil
}

// valid reports whether a drill can have written the state. Cleanup deletes
// what the state names, so a file that was edited or planted in a repository
// must not be able to name anything but the blackout.
func (s *State) valid() bool {
	return s.Policy == PolicyName && len(s.Roles) > 0 && !slices.ContainsFunc(s.Roles, func(role string) bool {
		return !awsid.IsRoleARN(role) || s.Endpoint == "" && strings.Split(role, ":")[4] != s.Account
	})
}

// Create saves the state of a new drill. It fails if there is one already, so
// that two drills cannot overwrite each other's record.
func (f *StateFile) Create(s *State) error {
	if err := os.MkdirAll(filepath.Dir(f.path), 0o750); err != nil {
		return err
	}
	file, err := os.OpenFile(f.path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := errors.Join(file.Close(), f.Save(s)); err != nil {
		return errors.Join(err, f.Delete())
	}
	return nil
}

// Save writes the state and makes sure that it is on disk.
func (f *StateFile) Save(s *State) (err error) {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(f.path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "state-*")
	if err != nil {
		return err
	}
	_, err = tmp.Write(append(data, '\n'))
	err = errors.Join(err, tmp.Sync(), tmp.Close())
	if err == nil {
		err = os.Rename(tmp.Name(), f.path)
	}
	if err != nil {
		return errors.Join(err, os.Remove(tmp.Name()))
	}
	return nil
}

// Delete removes the state. It is no error if there is none.
func (f *StateFile) Delete() error {
	if err := os.Remove(f.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
