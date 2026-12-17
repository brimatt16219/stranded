package drill

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/brimatt16219/stranded/internal/awsid"
	"github.com/brimatt16219/stranded/internal/config"
)

// cleanupTimeout limits the restore step, which runs even after an interrupt.
const cleanupTimeout = 2 * time.Minute

// SandboxTag marks an account as a sandbox in AWS Organizations.
const SandboxTag = "ssc:sandbox"

// Roles changes the inline policies of roles.
type Roles interface {
	// HasPolicy reports whether a role has an inline policy.
	HasPolicy(ctx context.Context, role, policy string) (bool, error)
	PutPolicy(ctx context.Context, role, policy, document string) error
	// DeletePolicy removes a policy. A policy that is not there is no error.
	DeletePolicy(ctx context.Context, role, policy string) error
}

// Account answers questions about the account that a drill would run in.
type Account interface {
	ID(ctx context.Context) (string, error)
	// Tag returns a tag that AWS Organizations has on the account.
	Tag(ctx context.Context, account, key string) (string, error)
}

// Experiments controls the Fault Injection Service.
type Experiments interface {
	Start(ctx context.Context, template string) (id string, err error)
	Stop(ctx context.Context, id string) error
	// Running lists the running experiments of a template.
	Running(ctx context.Context, template string) ([]string, error)
}

// Outcome is how a recovery ended.
type Outcome struct {
	Succeeded bool   `json:"succeeded"`
	Detail    string `json:"detail"`
}

// Step runs a part of a drill, such as the trigger or a success signal.
type Step func(ctx context.Context) (Outcome, error)

// Observer returns the calls that the role made between two moments.
type Observer func(ctx context.Context, from, to time.Time) ([]Observed, error)

// ErrRefused marks drills that were refused for safety. Nothing was changed.
var ErrRefused = errors.New("the drill was refused and nothing was changed")

// Authorize decides whether a real drill may run. The flag, the account number
// and the sandbox marking are all needed.
func Authorize(ctx context.Context, c *config.Config, p *config.RecoveryPath, account string, understood bool, a Account) error {
	refuse := func(format string, args ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{ErrRefused}, args...)...)
	}
	if !understood {
		return refuse("pass --i-understand-this-is-a-sandbox to confirm that the account holds nothing of value")
	}
	if !awsid.IsAccount(account) {
		return refuse("--account must be the 12-digit ID of the sandbox account")
	}
	if len(p.Roles) == 0 {
		return refuse("recovery path %s lists no roles, so there is nothing to take control planes from", p.Name)
	}
	for _, role := range p.Roles {
		if strings.Split(role, ":")[4] != account {
			return refuse("role %s is not in account %s", role, account)
		}
	}
	actual, err := a.ID(ctx)
	if err != nil {
		return refuse("the account of the current credentials could not be determined: %w", err)
	}
	if actual != account {
		return refuse("the current credentials belong to account %s and not to %s", actual, account)
	}
	if slices.Contains(c.SandboxAccounts, account) {
		return nil
	}
	value, err := a.Tag(ctx, account, SandboxTag)
	if err != nil {
		return refuse("account %s is not listed in sandbox_accounts, and its tags could not be read: %w", account, err)
	}
	if value != "true" {
		return refuse("account %s is not listed in sandbox_accounts and does not have the tag %s = true", account, SandboxTag)
	}
	return nil
}

// Plan is a drill that is ready to run.
type Plan struct {
	Path    string
	Account string
	// Endpoint is set for local drills.
	Endpoint string
	// Region is where the role, the trigger and experiments are addressed.
	Region      string
	RoleARNs    []string
	Policy      *Policy
	FISTemplate string
	Timeout     time.Duration
	// Settle is how long to wait until IAM has spread a change.
	Settle time.Duration

	Roles       Roles
	Experiments Experiments
	Trigger     Step
	// Signals must succeed after the trigger.
	Signals []Step
	Observe Observer
	State   *StateFile
}

// Result is what a drill found out.
type Result struct {
	Started, Finished time.Time
	Outcome           Outcome
	Calls             []Observed
	// Restored is true once the blackout is gone.
	Restored bool
}

var tracer = otel.Tracer("github.com/brimatt16219/stranded/internal/drill")

func span(ctx context.Context, name string, run func(ctx context.Context) error) error {
	ctx, s := tracer.Start(ctx, name)
	defer s.End()
	err := run(ctx)
	if err != nil {
		s.RecordError(err)
		s.SetStatus(codes.Error, err.Error())
	}
	return err
}

// Run runs a drill. Whatever happens after the state was saved, including an
// interrupt or a panic, the blackout is removed before Run returns. If that
// fails, the state stays on disk for "ssc drill cleanup".
func Run(ctx context.Context, p *Plan) (res *Result, err error) {
	ctx, s := tracer.Start(ctx, "drill", trace.WithAttributes(attribute.String("ssc.path", p.Path), attribute.Bool("ssc.local", p.Endpoint != "")))
	defer s.End()
	defer func() {
		if err != nil {
			s.SetStatus(codes.Error, err.Error())
		} else {
			s.SetAttributes(attribute.Bool("ssc.passed", res.Outcome.Succeeded))
		}
	}()
	if err := p.prepare(ctx); err != nil {
		return nil, err
	}
	res = &Result{Started: time.Now().UTC()}
	if err := p.blackout(ctx, res); err != nil {
		return res, err
	}
	err = span(ctx, "observe", func(ctx context.Context) error {
		calls, err := p.Observe(ctx, res.Started, res.Finished)
		res.Calls = calls
		return err
	})
	if err != nil {
		return res, fmt.Errorf("the recovery ran, but its calls could not be collected: %w", err)
	}
	return res, nil
}

// prepare checks that no other blackout is in the way.
func (p *Plan) prepare(ctx context.Context) error {
	if _, err := p.State.Load(); !errors.Is(err, ErrNoState) {
		if err != nil {
			return err
		}
		return fmt.Errorf("%w: an earlier drill was not cleaned up: run ssc drill cleanup first", ErrRefused)
	}
	for _, role := range p.RoleARNs {
		found, err := p.Roles.HasPolicy(ctx, roleName(role), PolicyName)
		if err != nil {
			return fmt.Errorf("%w: the policies of %s could not be read: %w", ErrRefused, role, err)
		}
		if found {
			return fmt.Errorf("%w: role %s already has the policy %s: run ssc drill cleanup --role %s first", ErrRefused, role, PolicyName, role)
		}
	}
	return nil
}

// roleName returns the name of a role, without the path in its ARN.
func roleName(arn string) string { return arn[strings.LastIndex(arn, "/")+1:] }

// blackout applies the policy, runs the recovery and restores everything.
func (p *Plan) blackout(ctx context.Context, res *Result) (err error) {
	document, err := p.Policy.Document()
	if err != nil {
		return err
	}
	// The state is on disk before anything changes, so that cleanup is
	// possible even if this process is killed.
	state := &State{Path: p.Path, Account: p.Account, Endpoint: p.Endpoint, Region: p.Region, Roles: p.RoleARNs, Policy: PolicyName, FISTemplate: p.FISTemplate, Started: res.Started}
	if err := p.State.Create(state); err != nil {
		return fmt.Errorf("%w: the cleanup record could not be saved: %w", ErrRefused, err)
	}
	defer func() {
		// The clean context outlives an interrupt of the drill.
		clean, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		defer cancel()
		restoreErr := span(clean, "restore", func(ctx context.Context) error {
			return Cleanup(ctx, state, p.State, p.Roles, p.Experiments)
		})
		res.Restored = restoreErr == nil
		if restoreErr != nil {
			err = errors.Join(err, fmt.Errorf("the blackout could not be removed, run ssc drill cleanup: %w", restoreErr))
		}
		if res.Finished.IsZero() {
			res.Finished = time.Now().UTC()
		}
	}()

	err = span(ctx, "apply blackout", func(ctx context.Context) error {
		// A request that is given up can still take effect, and then after the
		// cleanup. So an interrupt waits for the answer to a change.
		change := context.WithoutCancel(ctx)
		for _, role := range p.RoleARNs {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := p.Roles.PutPolicy(change, roleName(role), PolicyName, document); err != nil {
				return fmt.Errorf("the blackout could not be applied to %s: %w", role, err)
			}
			slog.InfoContext(ctx, "blackout applied", "role", role)
		}
		if p.FISTemplate != "" && ctx.Err() == nil {
			id, err := p.Experiments.Start(change, p.FISTemplate)
			if err != nil {
				return fmt.Errorf("the experiment could not be started: %w", err)
			}
			state.FISExperiment = id
			if err := p.State.Save(state); err != nil {
				return err
			}
		}
		return wait(ctx, p.Settle)
	})
	if err != nil {
		return err
	}
	return span(ctx, "run recovery", func(ctx context.Context) error {
		limited, cancel := context.WithTimeout(ctx, p.Timeout)
		defer cancel()
		for _, step := range append([]Step{p.Trigger}, p.Signals...) {
			outcome, err := step(limited)
			res.Finished = time.Now().UTC()
			switch {
			case ctx.Err() != nil:
				return fmt.Errorf("the drill was interrupted: %w", ctx.Err())
			case limited.Err() != nil:
				res.Outcome = Outcome{Detail: fmt.Sprintf("the recovery did not finish within %s", p.Timeout)}
				return nil
			case err != nil:
				return err
			}
			res.Outcome = outcome
			if !outcome.Succeeded {
				return nil
			}
		}
		return nil
	})
}

func wait(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Cleanup removes a blackout and stops its experiment. It tries every part,
// and deletes the state only if all of them worked. It can run again. Without
// a file, the state did not come from one.
func Cleanup(ctx context.Context, state *State, file *StateFile, roles Roles, experiments Experiments) error {
	var problems []error
	for _, role := range state.Roles {
		err := retry(ctx, func() error { return roles.DeletePolicy(ctx, roleName(role), state.Policy) })
		if err != nil {
			problems = append(problems, fmt.Errorf("policy %s of %s: %w", state.Policy, role, err))
		}
	}
	if state.FISTemplate != "" {
		ids := []string{state.FISExperiment}
		if state.FISExperiment == "" {
			// The process may have ended between the start of the experiment
			// and saving its ID.
			var err error
			if ids, err = experiments.Running(ctx, state.FISTemplate); err != nil {
				problems = append(problems, fmt.Errorf("experiments of %s: %w", state.FISTemplate, err))
			}
		}
		for _, id := range ids {
			if err := retry(ctx, func() error { return experiments.Stop(ctx, id) }); err != nil {
				problems = append(problems, fmt.Errorf("experiment %s: %w", id, err))
			}
		}
	}
	if len(problems) > 0 {
		return errors.Join(problems...)
	}
	if file == nil {
		return nil
	}
	return file.Delete()
}

// retryDelay is the pause between attempts. Tests shorten it.
var retryDelay = 2 * time.Second

func retry(ctx context.Context, run func() error) error {
	var err error
	for range 4 {
		if err = run(); err == nil {
			return nil
		}
		if wait(ctx, retryDelay) != nil {
			return err
		}
	}
	return err
}
