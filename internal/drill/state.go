package drill

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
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
	if err := json.Unmarshal(data, s); err != nil || len(s.Roles) == 0 || s.Policy == "" {
		return nil, fmt.Errorf("%s is damaged: remove the policy %s from the recovery roles with ssc drill cleanup --role, then delete the file", f.path, PolicyName)
	}
	return s, nil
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
