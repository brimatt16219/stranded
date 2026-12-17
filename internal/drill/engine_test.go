package drill

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/brimatt16219/stranded/internal/config"
)

func TestMain(m *testing.M) {
	retryDelay, pollEvery = time.Millisecond, time.Millisecond
	os.Exit(m.Run())
}

const role = "arn:aws:iam::123456789012:role/ops/failover"

var errFake = errors.New("fake failure")

// fakeRoles keeps policies in memory and writes down what happens.
type fakeRoles struct {
	log      []string
	policies map[string]string
	state    *StateFile
	// failPut and failDelete make calls fail. failDelete counts down.
	failPut    string
	failDelete int
	failHas    bool
	// onPut runs while a policy is being attached. late is the effect of a
	// request that was given up.
	onPut, late func()
	// unsafe is set if a policy was attached before the state was saved.
	unsafe bool
}

func (f *fakeRoles) HasPolicy(_ context.Context, role, policy string) (bool, error) {
	if f.failHas {
		return false, errFake
	}
	_, ok := f.policies[role+"/"+policy]
	return ok, nil
}

func (f *fakeRoles) PutPolicy(ctx context.Context, role, policy, document string) error {
	if f.onPut != nil {
		f.onPut()
		if ctx.Err() != nil {
			// The service got the request, but nobody waits for the answer.
			f.late = func() { f.policies[role+"/"+policy] = document }
			return ctx.Err()
		}
	}
	f.log = append(f.log, "put "+role)
	if _, err := f.state.Load(); err != nil {
		f.unsafe = true
	}
	if f.failPut == role {
		return errFake
	}
	f.policies[role+"/"+policy] = document
	return nil
}

func (f *fakeRoles) DeletePolicy(ctx context.Context, role, policy string) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	f.log = append(f.log, "delete "+role)
	if f.failDelete > 0 {
		f.failDelete--
		return errFake
	}
	delete(f.policies, role+"/"+policy)
	return nil
}

type fakeExperiments struct {
	running   []string
	failStart bool
}

func (f *fakeExperiments) Start(context.Context, string) (string, error) {
	if f.failStart {
		return "", errFake
	}
	f.running = append(f.running, "EXP1")
	return "EXP1", nil
}

func (f *fakeExperiments) Stop(_ context.Context, id string) error {
	f.running = slices.DeleteFunc(f.running, func(r string) bool { return r == id })
	return nil
}

func (f *fakeExperiments) Running(context.Context, string) ([]string, error) {
	return slices.Clone(f.running), nil
}

func succeed(context.Context) (Outcome, error) {
	return Outcome{Succeeded: true, Detail: "done"}, nil
}

func newPlan(t *testing.T) (*Plan, *fakeRoles, *fakeExperiments) {
	t.Helper()
	state := NewStateFile(t.TempDir())
	roles := &fakeRoles{policies: map[string]string{}, state: state}
	experiments := &fakeExperiments{}
	policy, _ := Blackout(load(t), []string{"us-west-2"})
	return &Plan{
		Path: "p", Account: "123456789012", Region: "us-west-2", RoleARNs: []string{role}, Policy: policy, Timeout: time.Minute,
		Roles: roles, Experiments: experiments, Trigger: succeed, State: state,
		Observe: func(context.Context, time.Time, time.Time) ([]Observed, error) { return nil, nil },
	}, roles, experiments
}

// clean fails unless nothing of a drill is left.
func clean(t *testing.T, p *Plan, roles *fakeRoles, experiments *fakeExperiments) {
	t.Helper()
	if roles.late != nil {
		roles.late()
	}
	if len(roles.policies) != 0 {
		t.Errorf("policies are left: %v", roles.policies)
	}
	if len(experiments.running) != 0 {
		t.Errorf("experiments are running: %v", experiments.running)
	}
	if _, err := p.State.Load(); !errors.Is(err, ErrNoState) {
		t.Errorf("state is left: %v", err)
	}
	if roles.unsafe {
		t.Error("a policy was attached before the cleanup record was saved")
	}
}

func TestRun(t *testing.T) {
	p, roles, experiments := newPlan(t)
	p.FISTemplate = "EXT1"
	p.Trigger = func(ctx context.Context) (Outcome, error) {
		// During the recovery the blackout is in place and recorded.
		document := roles.policies["failover/"+PolicyName]
		if !strings.Contains(document, "route53:*") || len(experiments.running) != 1 {
			t.Errorf("blackout = %q, experiments = %v", document, experiments.running)
		}
		if s, err := p.State.Load(); err != nil || s.FISExperiment != "EXP1" || s.Roles[0] != role {
			t.Errorf("state = %+v, %v", s, err)
		}
		return succeed(ctx)
	}
	res, err := Run(t.Context(), p)
	if err != nil || !res.Outcome.Succeeded || !res.Restored || res.Finished.Before(res.Started) {
		t.Errorf("result = %+v, %v", res, err)
	}
	clean(t, p, roles, experiments)
	if !slices.Equal(roles.log, []string{"put failover", "delete failover"}) {
		t.Errorf("log = %q", roles.log)
	}
}

// TestCleanupIsGuaranteed ends the drill in every way it can end.
func TestCleanupIsGuaranteed(t *testing.T) {
	tests := []struct {
		name string
		edit func(p *Plan, r *fakeRoles, e *fakeExperiments, cancel context.CancelFunc)
		// failed is true if Run must return an error, and passed if the
		// recovery must count as successful.
		failed, passed bool
	}{
		{"recovery fails", func(p *Plan, _ *fakeRoles, _ *fakeExperiments, _ context.CancelFunc) {
			p.Trigger = func(context.Context) (Outcome, error) { return Outcome{Detail: "exit 1"}, nil }
		}, false, false},
		{"trigger breaks", func(p *Plan, _ *fakeRoles, _ *fakeExperiments, _ context.CancelFunc) {
			p.Trigger = func(context.Context) (Outcome, error) { return Outcome{}, errFake }
		}, true, false},
		{"interrupted during the recovery", func(p *Plan, _ *fakeRoles, _ *fakeExperiments, cancel context.CancelFunc) {
			p.Trigger = func(ctx context.Context) (Outcome, error) {
				cancel()
				<-ctx.Done()
				return Outcome{}, ctx.Err()
			}
		}, true, false},
		{"interrupted while IAM settles", func(p *Plan, r *fakeRoles, _ *fakeExperiments, cancel context.CancelFunc) {
			p.Settle = time.Hour
			r.onPut = func() { time.AfterFunc(10*time.Millisecond, cancel) }
		}, true, false},
		{"interrupted while the policy is attached", func(_ *Plan, r *fakeRoles, _ *fakeExperiments, cancel context.CancelFunc) {
			r.onPut = cancel
		}, true, false},
		{"recovery hangs", func(p *Plan, _ *fakeRoles, _ *fakeExperiments, _ context.CancelFunc) {
			p.Timeout = 10 * time.Millisecond
			p.Trigger = func(ctx context.Context) (Outcome, error) {
				<-ctx.Done()
				return Outcome{}, ctx.Err()
			}
		}, false, false},
		{"signal fails", func(p *Plan, _ *fakeRoles, _ *fakeExperiments, _ context.CancelFunc) {
			p.Signals = []Step{func(context.Context) (Outcome, error) { return Outcome{Detail: "unhealthy"}, nil }}
		}, false, false},
		{"second role cannot be changed", func(p *Plan, r *fakeRoles, _ *fakeExperiments, _ context.CancelFunc) {
			p.RoleARNs = append(p.RoleARNs, "arn:aws:iam::123456789012:role/second")
			r.failPut = "second"
		}, true, false},
		{"experiment does not start", func(p *Plan, _ *fakeRoles, e *fakeExperiments, _ context.CancelFunc) {
			p.FISTemplate, e.failStart = "EXT1", true
		}, true, false},
		{"observer fails", func(p *Plan, _ *fakeRoles, _ *fakeExperiments, _ context.CancelFunc) {
			p.Observe = func(context.Context, time.Time, time.Time) ([]Observed, error) { return nil, errFake }
		}, true, true},
		{"deleting works on the third try", func(_ *Plan, r *fakeRoles, _ *fakeExperiments, _ context.CancelFunc) { r.failDelete = 2 }, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, roles, experiments := newPlan(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			tt.edit(p, roles, experiments, cancel)
			res, err := Run(ctx, p)
			if (err != nil) != tt.failed || res == nil || res.Outcome.Succeeded != tt.passed || !res.Restored {
				t.Errorf("result = %+v, error = %v", res, err)
			}
			if len(roles.log) == 0 || !strings.HasPrefix(roles.log[0], "put") {
				t.Errorf("the blackout was never applied: %q", roles.log)
			}
			clean(t, p, roles, experiments)
		})
	}
}

func TestCleanupAfterPanic(t *testing.T) {
	p, roles, experiments := newPlan(t)
	p.Trigger = func(context.Context) (Outcome, error) { panic("boom") }
	func() {
		defer func() {
			if recover() == nil {
				t.Error("the panic was lost")
			}
		}()
		_, _ = Run(t.Context(), p)
	}()
	clean(t, p, roles, experiments)
}

// TestFailedCleanupKeepsTheRecord covers the worst case: the blackout cannot
// be removed now, so a later cleanup must be able to.
func TestFailedCleanupKeepsTheRecord(t *testing.T) {
	p, roles, experiments := newPlan(t)
	roles.failDelete = 1000
	res, err := Run(t.Context(), p)
	if err == nil || !strings.Contains(err.Error(), "ssc drill cleanup") || res.Restored {
		t.Errorf("result = %+v, error = %v", res, err)
	}
	state, err := p.State.Load()
	if err != nil || len(roles.policies) != 1 {
		t.Fatalf("state = %v, %v, policies = %v", state, err, roles.policies)
	}
	// No other drill starts until then.
	if _, err := Run(t.Context(), p); !errors.Is(err, ErrRefused) {
		t.Errorf("a second drill: %v", err)
	}
	roles.failDelete = 0
	if err := Cleanup(t.Context(), state, p.State, roles, experiments); err != nil {
		t.Fatal(err)
	}
	clean(t, p, roles, experiments)
	// Cleaning up twice is harmless.
	if err := Cleanup(t.Context(), state, p.State, roles, experiments); err != nil {
		t.Error(err)
	}
}

// TestCleanupFindsLostExperiments covers a process that was killed after it
// started an experiment and before it saved the ID.
func TestCleanupFindsLostExperiments(t *testing.T) {
	p, roles, experiments := newPlan(t)
	experiments.running = []string{"EXP9"}
	state := &State{Roles: []string{role}, Policy: PolicyName, FISTemplate: "EXT1"}
	if err := p.State.Save(state); err != nil {
		t.Fatal(err)
	}
	if err := Cleanup(t.Context(), state, p.State, roles, experiments); err != nil {
		t.Fatal(err)
	}
	clean(t, p, roles, experiments)
}

func TestRefusals(t *testing.T) {
	tests := map[string]func(p *Plan, r *fakeRoles){
		"leftover policy":     func(_ *Plan, r *fakeRoles) { r.policies["failover/"+PolicyName] = "{}" },
		"role cannot be read": func(_ *Plan, r *fakeRoles) { r.failHas = true },
		"state cannot be saved": func(p *Plan, r *fakeRoles) {
			// A file where the directory should be.
			file := filepath.Join(t.TempDir(), "file")
			if err := os.WriteFile(file, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			p.State = &StateFile{filepath.Join(file, "x", "state.json")}
			r.state = p.State
		},
	}
	for name, edit := range tests {
		t.Run(name, func(t *testing.T) {
			p, roles, _ := newPlan(t)
			edit(p, roles)
			if _, err := Run(t.Context(), p); err == nil {
				t.Error("the drill ran")
			}
			if len(roles.log) != 0 {
				t.Errorf("something was changed: %q", roles.log)
			}
		})
	}
}

type fakeAccount struct {
	id, tag         string
	failID, failOrg bool
	asked           int
}

func (f *fakeAccount) ID(context.Context) (string, error) {
	f.asked++
	if f.failID {
		return "", errFake
	}
	return f.id, nil
}

func (f *fakeAccount) Tag(_ context.Context, _, key string) (string, error) {
	if f.failOrg {
		return "", errFake
	}
	if key != SandboxTag {
		return "", nil
	}
	return f.tag, nil
}

func TestAuthorize(t *testing.T) {
	const account = "123456789012"
	path := func(roles ...string) *config.RecoveryPath { return &config.RecoveryPath{Name: "p", Roles: roles} }
	listed := &config.Config{SandboxAccounts: []string{account}}
	tests := []struct {
		name       string
		c          *config.Config
		p          *config.RecoveryPath
		account    string
		understood bool
		a          *fakeAccount
		want       string // empty if the drill may run
	}{
		{"listed", listed, path(role), account, true, &fakeAccount{id: account}, ""},
		{"tagged", &config.Config{}, path(role), account, true, &fakeAccount{id: account, tag: "true"}, ""},
		{"listed, without access to the organization", listed, path(role), account, true, &fakeAccount{id: account, failOrg: true}, ""},
		{"no flag", listed, path(role), account, false, &fakeAccount{id: account}, "--i-understand-this-is-a-sandbox"},
		{"no account", listed, path(role), "", true, &fakeAccount{id: account}, "--account"},
		{"not marked", &config.Config{}, path(role), account, true, &fakeAccount{id: account}, "does not have the tag"},
		{"tag is not true", &config.Config{}, path(role), account, true, &fakeAccount{id: account, tag: "yes"}, "does not have the tag"},
		{"another account is listed", &config.Config{SandboxAccounts: []string{"999999999999"}}, path(role), account, true, &fakeAccount{id: account}, "does not have the tag"},
		{"tags cannot be read", &config.Config{}, path(role), account, true, &fakeAccount{id: account, failOrg: true}, "could not be read"},
		{"credentials of another account", listed, path(role), account, true, &fakeAccount{id: "999999999999"}, "belong to account 999999999999"},
		{"identity unknown", listed, path(role), account, true, &fakeAccount{failID: true}, "could not be determined"},
		{"role in another account", listed, path("arn:aws:iam::999999999999:role/x"), account, true, &fakeAccount{id: account}, "is not in account"},
		{"no roles", listed, path(), account, true, &fakeAccount{id: account}, "lists no roles"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := Authorize(t.Context(), tt.c, tt.p, tt.account, tt.understood, tt.a)
			if tt.want == "" {
				if err != nil {
					t.Errorf("refused: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want %q", err, tt.want)
			}
		})
	}
	// Without the flag, AWS is not even asked.
	a := &fakeAccount{id: account}
	if err := Authorize(t.Context(), listed, path(role), account, false, a); err == nil || a.asked != 0 {
		t.Errorf("error = %v, asked %d times", err, a.asked)
	}
}

// TestStateNamesOnlyBlackouts plants records that would make cleanup delete
// something that no drill has created.
func TestStateNamesOnlyBlackouts(t *testing.T) {
	good := State{Account: "123456789012", Roles: []string{role}, Policy: PolicyName}
	tests := map[string]func(s *State){
		"another policy":      func(s *State) { s.Policy = "AdministratorGuardrail" },
		"no policy":           func(s *State) { s.Policy = "" },
		"no roles":            func(s *State) { s.Roles = nil },
		"a name, not a role":  func(s *State) { s.Roles = []string{role, "failover"} },
		"role elsewhere":      func(s *State) { s.Account = "210987654321" },
		"a user, not a role":  func(s *State) { s.Roles = []string{"arn:aws:iam::123456789012:user/x"} },
		"nothing is not AWS":  func(s *State) { *s = State{} },
		"endpoint, no policy": func(s *State) { s.Endpoint, s.Policy = "http://127.0.0.1:4566", "x" },
	}
	for name, edit := range tests {
		t.Run(name, func(t *testing.T) {
			f, s := NewStateFile(t.TempDir()), good
			edit(&s)
			if err := f.Save(&s); err != nil {
				t.Fatal(err)
			}
			if got, err := f.Load(); err == nil || errors.Is(err, ErrNoState) {
				t.Errorf("state = %+v, %v", got, err)
			}
		})
	}
	f := NewStateFile(t.TempDir())
	if err := f.Create(&good); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Load(); err != nil {
		t.Error(err)
	}
	if err := f.Create(&good); err == nil {
		t.Error("a second drill replaced the record of the first")
	}
}

func TestStateFile(t *testing.T) {
	f := NewStateFile(t.TempDir())
	if _, err := f.Load(); !errors.Is(err, ErrNoState) {
		t.Errorf("error = %v", err)
	}
	if err := f.Delete(); err != nil {
		t.Errorf("deleting nothing: %v", err)
	}
	want := &State{Path: "p", Account: "123456789012", Roles: []string{role}, Policy: PolicyName, Started: time.Now().UTC()}
	for range 2 { // It can be replaced.
		if err := f.Save(want); err != nil {
			t.Fatal(err)
		}
	}
	got, err := f.Load()
	if err != nil || got.Path != "p" || !got.Started.Equal(want.Started) {
		t.Errorf("state = %+v, %v", got, err)
	}
	for _, damaged := range []string{"{", "{}", `{"roles":["x"]}`} {
		if err := os.WriteFile(f.Path(), []byte(damaged), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := f.Load(); err == nil || errors.Is(err, ErrNoState) {
			t.Errorf("damaged state %q: %v", damaged, err)
		}
	}
}
