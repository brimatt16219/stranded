package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/brimatt16219/stranded/internal/awsid"
	"github.com/brimatt16219/stranded/internal/config"
	"github.com/brimatt16219/stranded/internal/drill"
	"github.com/brimatt16219/stranded/internal/scan"
	"github.com/brimatt16219/stranded/internal/telemetry"
)

// iamSettle is how long a real drill waits for IAM changes to spread.
const iamSettle = 20 * time.Second

type drillOptions struct {
	config, plan, endpoint, account string
	local, understood               bool
	trailWait                       time.Duration
}

func newDrillCommand() *cobra.Command {
	o := &drillOptions{}
	cmd := &cobra.Command{
		Use:   "drill <recovery path>",
		Short: "Run a recovery path while its control planes are denied",
		Long: "drill attaches a policy to the recovery roles that denies every control-plane\n" +
			"action the knowledge base marks as unsafe, runs the recovery path, removes the\n" +
			"policy, and reports every denied call.\n\n" +
			"With --local it runs against LocalStack on this machine. Otherwise it changes\n" +
			"roles in a real account. That account must be marked as a sandbox, its number\n" +
			"must be given, and --i-understand-this-is-a-sandbox is needed. Never use an\n" +
			"account that serves anything you care about.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDrill(cmd, o, args[0])
		},
	}
	cmd.PersistentFlags().StringVar(&o.config, "config", config.FileName, "configuration file")
	cmd.PersistentFlags().BoolVar(&o.local, "local", false, "use LocalStack on this machine instead of AWS")
	cmd.PersistentFlags().StringVar(&o.endpoint, "endpoint", "http://127.0.0.1:4566", "address of LocalStack, which must be on this machine")
	cmd.Flags().StringVar(&o.plan, "plan", "", "Terraform plan, to compare denied calls with the static findings")
	cmd.Flags().StringVar(&o.account, "account", "", "ID of the sandbox account")
	cmd.Flags().BoolVar(&o.understood, "i-understand-this-is-a-sandbox", false, "confirm that the account holds nothing of value")
	cmd.Flags().DurationVar(&o.trailWait, "trail-wait", 10*time.Minute, "how long to wait for CloudTrail events after a real drill")
	cmd.AddCommand(newDrillCleanupCommand(o))
	return cmd
}

func runDrill(cmd *cobra.Command, o *drillOptions, name string) (err error) {
	ctx := cmd.Context()
	stopTraces, err := telemetry.Setup(ctx, Version)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, stopTraces()) }()

	s, err := buildGraph(cmd.ErrOrStderr(), o.config, o.plan)
	if err != nil {
		return err
	}
	p, ok := s.Config.Path(name)
	switch {
	case !ok:
		return &ExitError{Code: ExitUsage, Err: fmt.Errorf("there is no recovery path %q in %s", name, o.config)}
	case p.Drill == nil:
		return &ExitError{Code: ExitConfig, Err: fmt.Errorf("recovery path %s has no drill settings, which say how to run it", name)}
	case len(p.Roles) == 0:
		return &ExitError{Code: ExitConfig, Err: fmt.Errorf("recovery path %s lists no roles, so there is nothing to take control planes from", name)}
	}
	policy, notes := drill.Blackout(s.KB, s.Config.Regions(p))
	plan := &drill.Plan{
		Path: name, Region: s.Config.DrillRegion(p), RoleARNs: p.Roles, Policy: policy,
		FISTemplate: p.Drill.FISTemplate, Timeout: p.Drill.Limit(), State: drill.NewStateFile(s.Config.Dir),
	}
	if o.local {
		gateway, localErr := prepareLocal(cmd, o, s, p, plan)
		if localErr != nil {
			return localErr
		}
		defer func() { err = errors.Join(err, gateway.Close()) }()
	} else if err := prepareSandbox(cmd, o, s, p, plan); err != nil {
		return err
	}

	res, err := drill.Run(ctx, plan)
	if err != nil {
		if errors.Is(err, drill.ErrRefused) {
			return &ExitError{Code: ExitConfig, Err: err}
		}
		return err
	}
	r := drill.NewReport(plan, res, s.Graph, s.KB, Version, notes)
	file, err := r.Save(s.Config.Dir)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s\nsaved as %s\n", r.Markdown(), file); err != nil {
		return err
	}
	if !r.Passed {
		return &ExitError{Code: ExitDrillFailed, Err: fmt.Errorf("the drill of %s failed: %s", name, r.Outcome.Detail)}
	}
	return nil
}

// prepareLocal connects a plan to LocalStack through the gateway.
func prepareLocal(cmd *cobra.Command, o *drillOptions, s *scan.Result, p *config.RecoveryPath, plan *drill.Plan) (*drill.Gateway, error) {
	if len(p.Drill.Local.Commands) == 0 {
		return nil, &ExitError{Code: ExitConfig, Err: fmt.Errorf("recovery path %s has no local commands in its drill settings", p.Name)}
	}
	if o.account != "" || o.understood {
		return nil, &ExitError{Code: ExitUsage, Err: errors.New("--local never touches an AWS account, so it takes neither --account nor --i-understand-this-is-a-sandbox")}
	}
	cfg, err := drill.LoadAWS(cmd.Context(), plan.Region, o.endpoint)
	if err != nil {
		return nil, &ExitError{Code: ExitUsage, Err: err}
	}
	account, err := drill.NewAccount(cfg).ID(cmd.Context())
	if err != nil {
		return nil, &ExitError{Code: ExitConfig, Err: fmt.Errorf("LocalStack does not answer at %s: start it with docker compose up --detach --wait: %w", o.endpoint, err)}
	}
	gateway, err := drill.NewGateway(cmd.Context(), s.KB, plan.Policy, o.endpoint)
	if err != nil {
		return nil, err
	}
	plan.Account, plan.Endpoint, plan.FISTemplate = account, o.endpoint, ""
	plan.Roles = drill.NewRoles(cfg)
	plan.Trigger = drill.Command(p.Drill.Local.Commands, s.Config.Dir, drill.LocalEnv(gateway.URL(), plan.Region, p.Drill.Local.Env), cmd.ErrOrStderr())
	plan.Observe = gateway.Observe
	return gateway, nil
}

// prepareSandbox checks that a real drill is allowed and connects the plan to
// AWS. Nothing is changed before the check has passed.
func prepareSandbox(cmd *cobra.Command, o *drillOptions, s *scan.Result, p *config.RecoveryPath, plan *drill.Plan) error {
	cfg, err := drill.LoadAWS(cmd.Context(), plan.Region, "")
	if err != nil {
		return err
	}
	if err := drill.Authorize(cmd.Context(), s.Config, p, o.account, o.understood, drill.NewAccount(cfg)); err != nil {
		return &ExitError{Code: ExitConfig, Err: err}
	}
	plan.Account, plan.Settle = o.account, iamSettle
	plan.Roles, plan.Experiments = drill.NewRoles(cfg), drill.NewExperiments(cfg)
	t := &p.Drill.Trigger
	switch {
	case t.Lambda != "":
		plan.Trigger = drill.InvokeFunction(cfg, t.Lambda, t.Payload)
	case t.StepFunction != "":
		plan.Trigger = drill.StartStateMachine(cfg, t.StepFunction, t.Payload)
	case t.Workflow != "":
		plan.Trigger = drill.DispatchWorkflow(t.Repository, t.Workflow, t.Ref, os.Getenv("GITHUB_TOKEN"))
	case len(t.Command) > 0:
		plan.Trigger = drill.Command([][]string{t.Command}, s.Config.Dir, os.Environ(), cmd.ErrOrStderr())
	default:
		return &ExitError{Code: ExitConfig, Err: fmt.Errorf("recovery path %s has local commands only: add a trigger to its drill settings", p.Name)}
	}
	if p.Drill.Success.URL != "" {
		plan.Signals = append(plan.Signals, drill.HealthCheck(p.Drill.Success.URL))
	}
	if p.Drill.Success.Alarm != "" {
		plan.Signals = append(plan.Signals, drill.AlarmOK(cfg, p.Drill.Success.Alarm))
	}
	// Events of global services are in us-east-1.
	regions := slices.Clone(s.Config.Regions(p))
	if !slices.Contains(regions, "us-east-1") {
		regions = append(regions, "us-east-1")
	}
	plan.Observe = drill.TrailObserver(cfg, s.KB, regions, p.Roles, o.trailWait)
	return nil
}

func newDrillCleanupCommand(o *drillOptions) *cobra.Command {
	var role string
	cmd := &cobra.Command{
		Use:   "cleanup",
		Short: "Remove a blackout that an earlier drill left behind",
		Long: "cleanup removes the blackout policy and stops the experiment of the last drill,\n" +
			"as recorded next to the configuration. With --role it removes the policy from\n" +
			"one role without a record. It only ever deletes the policy " + drill.PolicyName + ".",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := config.Load(o.config)
			if err != nil {
				return &ExitError{Code: ExitConfig, Err: err}
			}
			file := drill.NewStateFile(c.Dir)
			state, err := file.Load()
			recorded := !errors.Is(err, drill.ErrNoState)
			switch {
			case role != "":
				if !awsid.IsRoleARN(role) {
					return &ExitError{Code: ExitUsage, Err: fmt.Errorf("--role: %q is not the ARN of a role", role)}
				}
				state = &drill.State{Roles: []string{role}, Policy: drill.PolicyName, Region: "us-east-1", Account: strings.Split(role, ":")[4]}
				if o.local {
					state.Endpoint = o.endpoint
				}
				// A record can be about other roles, so it stays.
				file = nil
			case errors.Is(err, drill.ErrNoState):
				_, err := io.WriteString(cmd.OutOrStdout(), "nothing to clean up\n")
				return err
			case err != nil:
				return &ExitError{Code: ExitConfig, Err: err}
			}
			cfg, err := drill.LoadAWS(cmd.Context(), state.Region, state.Endpoint)
			if err != nil {
				return err
			}
			if state.Endpoint == "" {
				actual, err := drill.NewAccount(cfg).ID(cmd.Context())
				if err != nil {
					return err
				}
				if actual != state.Account {
					return &ExitError{Code: ExitConfig, Err: fmt.Errorf("the blackout is in account %s, but the current credentials belong to %s", state.Account, actual)}
				}
			}
			if err := drill.Cleanup(cmd.Context(), state, file, drill.NewRoles(cfg), drill.NewExperiments(cfg)); err != nil {
				return err
			}
			text := fmt.Sprintf("removed the blackout from %s\n", strings.Join(state.Roles, ", "))
			if role != "" && recorded {
				text += "the record of an earlier drill is still there: run ssc drill cleanup without --role as well\n"
			}
			_, err = io.WriteString(cmd.OutOrStdout(), text)
			return err
		},
	}
	cmd.Flags().StringVar(&role, "role", "", "ARN of a role to clean up without a record")
	return cmd
}
