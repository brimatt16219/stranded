package drill

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	cwtypes "github.com/aws/aws-sdk-go-v2/service/cloudwatch/types"
	"github.com/aws/aws-sdk-go-v2/service/fis"
	fistypes "github.com/aws/aws-sdk-go-v2/service/fis/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	"github.com/aws/aws-sdk-go-v2/service/sfn"
	sfntypes "github.com/aws/aws-sdk-go-v2/service/sfn/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	trail "github.com/brimatt16219/stranded/internal/analyze/cloudtrail"
	"github.com/brimatt16219/stranded/internal/kb"
)

// callTimeout limits single requests to AWS.
const callTimeout = 30 * time.Second

// LoadAWS returns the AWS configuration of a drill. With an endpoint it only
// talks to that endpoint, with fixed credentials that are valid nowhere else.
func LoadAWS(ctx context.Context, region, endpoint string) (aws.Config, error) {
	options := []func(*awsconfig.LoadOptions) error{awsconfig.WithRegion(region), awsconfig.WithRetryMaxAttempts(5)}
	if endpoint != "" {
		if err := Loopback(endpoint); err != nil {
			return aws.Config{}, err
		}
		options = append(options,
			awsconfig.WithBaseEndpoint(endpoint),
			awsconfig.WithCredentialsProvider(credentials.NewStaticCredentialsProvider("test", "test", "")),
			awsconfig.WithSharedConfigFiles(nil), awsconfig.WithSharedCredentialsFiles(nil),
		)
	}
	return awsconfig.LoadDefaultConfig(ctx, options...)
}

type iamRoles struct{ client *iam.Client }

// NewRoles returns Roles on IAM.
func NewRoles(cfg aws.Config) Roles { return &iamRoles{iam.NewFromConfig(cfg)} }

func (r *iamRoles) HasPolicy(ctx context.Context, role, policy string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	// Reading the role first tells a missing role from a missing policy.
	if _, err := r.client.GetRole(ctx, &iam.GetRoleInput{RoleName: &role}); err != nil {
		return false, err
	}
	_, err := r.client.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: &role, PolicyName: &policy})
	if _, missing := errors.AsType[*iamtypes.NoSuchEntityException](err); missing {
		return false, nil
	}
	return err == nil, err
}

func (r *iamRoles) PutPolicy(ctx context.Context, role, policy, document string) error {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	_, err := r.client.PutRolePolicy(ctx, &iam.PutRolePolicyInput{RoleName: &role, PolicyName: &policy, PolicyDocument: &document})
	return err
}

func (r *iamRoles) DeletePolicy(ctx context.Context, role, policy string) error {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	_, err := r.client.DeleteRolePolicy(ctx, &iam.DeleteRolePolicyInput{RoleName: &role, PolicyName: &policy})
	if _, missing := errors.AsType[*iamtypes.NoSuchEntityException](err); missing {
		return nil
	}
	return err
}

type awsAccount struct {
	sts  *sts.Client
	orgs *organizations.Client
}

// NewAccount returns Account on STS and Organizations.
func NewAccount(cfg aws.Config) Account {
	return &awsAccount{sts.NewFromConfig(cfg), organizations.NewFromConfig(cfg)}
}

func (a *awsAccount) ID(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	out, err := a.sts.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return "", err
	}
	return aws.ToString(out.Account), nil
}

func (a *awsAccount) Tag(ctx context.Context, account, key string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	pages := organizations.NewListTagsForResourcePaginator(a.orgs, &organizations.ListTagsForResourceInput{ResourceId: &account})
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return "", err
		}
		for _, tag := range page.Tags {
			if aws.ToString(tag.Key) == key {
				return aws.ToString(tag.Value), nil
			}
		}
	}
	return "", nil
}

type fisExperiments struct{ client *fis.Client }

// NewExperiments returns Experiments on the Fault Injection Service.
func NewExperiments(cfg aws.Config) Experiments { return &fisExperiments{fis.NewFromConfig(cfg)} }

func (f *fisExperiments) Start(ctx context.Context, template string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	out, err := f.client.StartExperiment(ctx, &fis.StartExperimentInput{ExperimentTemplateId: &template, ClientToken: aws.String(fmt.Sprintf("ssc-%d", time.Now().UnixNano()))})
	if err != nil {
		return "", err
	}
	if out.Experiment == nil {
		return "", errors.New("the service returned no experiment")
	}
	return aws.ToString(out.Experiment.Id), nil
}

func (f *fisExperiments) Stop(ctx context.Context, id string) error {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	out, err := f.client.GetExperiment(ctx, &fis.GetExperimentInput{Id: &id})
	if err != nil {
		return err
	}
	if out.Experiment != nil && out.Experiment.State != nil {
		switch out.Experiment.State.Status {
		case fistypes.ExperimentStatusCompleted, fistypes.ExperimentStatusStopped, fistypes.ExperimentStatusFailed, fistypes.ExperimentStatusCancelled:
			return nil
		case fistypes.ExperimentStatusPending, fistypes.ExperimentStatusInitiating, fistypes.ExperimentStatusRunning, fistypes.ExperimentStatusStopping:
		}
	}
	_, err = f.client.StopExperiment(ctx, &fis.StopExperimentInput{Id: &id})
	return err
}

func (f *fisExperiments) Running(ctx context.Context, template string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	var out []string
	pages := fis.NewListExperimentsPaginator(f.client, &fis.ListExperimentsInput{ExperimentTemplateId: &template})
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, e := range page.Experiments {
			if e.State != nil && (e.State.Status == fistypes.ExperimentStatusRunning || e.State.Status == fistypes.ExperimentStatusInitiating || e.State.Status == fistypes.ExperimentStatusPending) {
				out = append(out, aws.ToString(e.Id))
			}
		}
	}
	return out, nil
}

// pollEvery is the pause between status checks. Tests shorten it.
var pollEvery = 5 * time.Second

// InvokeFunction returns a trigger that invokes a function and waits.
func InvokeFunction(cfg aws.Config, name, payload string) Step {
	client := lambda.NewFromConfig(cfg, func(o *lambda.Options) {
		// Functions can run for 15 minutes before they answer, and a retry
		// would run the recovery twice.
		o.HTTPClient = &http.Client{Timeout: 16 * time.Minute}
		o.RetryMaxAttempts = 1
	})
	return func(ctx context.Context) (Outcome, error) {
		out, err := client.Invoke(ctx, &lambda.InvokeInput{FunctionName: &name, Payload: body(payload)})
		if err != nil {
			return Outcome{}, fmt.Errorf("the function %s could not be invoked: %w", name, err)
		}
		if out.FunctionError != nil {
			return Outcome{Detail: fmt.Sprintf("the function %s failed with an %s error", name, strings.ToLower(*out.FunctionError))}, nil
		}
		return Outcome{Succeeded: true, Detail: fmt.Sprintf("the function %s succeeded", name)}, nil
	}
}

func body(payload string) []byte {
	if payload == "" {
		return []byte("{}")
	}
	return []byte(payload)
}

// StartStateMachine returns a trigger that runs a state machine to its end.
func StartStateMachine(cfg aws.Config, arn, payload string) Step {
	client := sfn.NewFromConfig(cfg)
	return func(ctx context.Context) (Outcome, error) {
		started, err := client.StartExecution(ctx, &sfn.StartExecutionInput{StateMachineArn: &arn, Input: aws.String(string(body(payload)))})
		if err != nil {
			return Outcome{}, fmt.Errorf("the state machine could not be started: %w", err)
		}
		for {
			out, err := client.DescribeExecution(ctx, &sfn.DescribeExecutionInput{ExecutionArn: started.ExecutionArn})
			if err != nil {
				return Outcome{}, err
			}
			if out.Status != sfntypes.ExecutionStatusRunning && out.Status != sfntypes.ExecutionStatusPendingRedrive {
				return Outcome{Succeeded: out.Status == sfntypes.ExecutionStatusSucceeded, Detail: "the state machine ended as " + string(out.Status)}, nil
			}
			if err := wait(ctx, pollEvery); err != nil {
				return Outcome{}, err
			}
		}
	}
}

// GitHubURL is the address of the GitHub API. Tests replace it.
var GitHubURL = "https://api.github.com"

// DispatchWorkflow returns a trigger that runs a GitHub Actions workflow. The
// token comes from GITHUB_TOKEN and is never logged.
func DispatchWorkflow(repository, file, ref, token string) Step {
	client := &http.Client{Timeout: callTimeout}
	request := func(ctx context.Context, method, path string, payload any, into any) (err error) {
		var in io.Reader
		if payload != nil {
			data, err := json.Marshal(payload)
			if err != nil {
				return err
			}
			in = bytes.NewReader(data)
		}
		req, err := http.NewRequestWithContext(ctx, method, GitHubURL+path, in)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/vnd.github+json")
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, resp.Body.Close()) }()
		if resp.StatusCode/100 != 2 {
			return fmt.Errorf("GitHub answered %s to %s %s", resp.Status, method, path)
		}
		if into == nil {
			return nil
		}
		return json.NewDecoder(io.LimitReader(resp.Body, 10<<20)).Decode(into)
	}
	return func(ctx context.Context) (Outcome, error) {
		if token == "" {
			return Outcome{}, errors.New("dispatching a workflow needs a token in GITHUB_TOKEN")
		}
		base := fmt.Sprintf("/repos/%s/actions/workflows/%s", repository, url.PathEscape(file))
		started := time.Now().UTC().Add(-5 * time.Second).Format(time.RFC3339)
		if err := request(ctx, http.MethodPost, base+"/dispatches", map[string]string{"ref": ref}, nil); err != nil {
			return Outcome{}, err
		}
		for {
			if err := wait(ctx, pollEvery); err != nil {
				return Outcome{}, err
			}
			var runs struct {
				Runs []struct {
					Status     string `json:"status"`
					Conclusion string `json:"conclusion"`
				} `json:"workflow_runs"`
			}
			query := "?event=workflow_dispatch&per_page=1&created=" + url.QueryEscape(">="+started)
			if err := request(ctx, http.MethodGet, base+"/runs"+query, nil, &runs); err != nil {
				return Outcome{}, err
			}
			if len(runs.Runs) > 0 && runs.Runs[0].Status == "completed" {
				return Outcome{Succeeded: runs.Runs[0].Conclusion == "success", Detail: "the workflow ended as " + runs.Runs[0].Conclusion}, nil
			}
		}
	}
}

// Command returns a trigger that runs programs in a directory, one after the
// other. All of them run, so that one failure does not hide the next. Their
// output goes to w, and not into the report.
func Command(commands [][]string, dir string, env []string, w io.Writer) Step {
	return func(ctx context.Context) (Outcome, error) {
		var failed []string
		for _, c := range commands {
			cmd := exec.CommandContext(ctx, c[0], c[1:]...) //nolint:gosec // The user configures the command, and no shell is involved.
			cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, env, w, w
			// Give the program a chance to stop its children.
			cmd.WaitDelay = 5 * time.Second
			err := cmd.Run()
			if ctx.Err() != nil {
				return Outcome{}, ctx.Err()
			}
			if exit, ok := errors.AsType[*exec.ExitError](err); ok {
				failed = append(failed, fmt.Sprintf("%s ended with %d", strings.Join(c, " "), exit.ExitCode()))
			} else if err != nil {
				return Outcome{}, fmt.Errorf("%s could not be run: %w", c[0], err)
			}
		}
		if len(failed) > 0 {
			return Outcome{Detail: strings.Join(failed, ", ")}, nil
		}
		return Outcome{Succeeded: true, Detail: "every command succeeded"}, nil
	}
}

// HealthCheck returns a signal that waits until an address answers with 2xx.
func HealthCheck(address string) Step {
	client := &http.Client{Timeout: 10 * time.Second}
	return func(ctx context.Context) (Outcome, error) {
		for {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, http.NoBody)
			if err != nil {
				return Outcome{}, err
			}
			if resp, err := client.Do(req); err == nil {
				if err := resp.Body.Close(); err != nil {
					return Outcome{}, err
				}
				if resp.StatusCode/100 == 2 {
					return Outcome{Succeeded: true, Detail: "the health check answered " + resp.Status}, nil
				}
			}
			if err := wait(ctx, pollEvery); err != nil {
				return Outcome{}, err
			}
		}
	}
}

// AlarmOK returns a signal that waits until an alarm is in the state OK.
func AlarmOK(cfg aws.Config, name string) Step {
	client := cloudwatch.NewFromConfig(cfg)
	return func(ctx context.Context) (Outcome, error) {
		for {
			out, err := client.DescribeAlarms(ctx, &cloudwatch.DescribeAlarmsInput{AlarmNames: []string{name}, AlarmTypes: []cwtypes.AlarmType{cwtypes.AlarmTypeMetricAlarm, cwtypes.AlarmTypeCompositeAlarm}})
			if err != nil {
				return Outcome{}, err
			}
			var states []cwtypes.StateValue
			for i := range out.MetricAlarms {
				states = append(states, out.MetricAlarms[i].StateValue)
			}
			for i := range out.CompositeAlarms {
				states = append(states, out.CompositeAlarms[i].StateValue)
			}
			if len(states) == 0 {
				return Outcome{}, fmt.Errorf("there is no alarm %s", name)
			}
			if states[0] == cwtypes.StateValueOk {
				return Outcome{Succeeded: true, Detail: "the alarm " + name + " is OK"}, nil
			}
			if err := wait(ctx, pollEvery); err != nil {
				return Outcome{}, err
			}
		}
	}
}

// TrailObserver returns an observer that reads CloudTrail in several regions.
// Events arrive with a delay, so it waits first.
func TrailObserver(cfg aws.Config, k *kb.KB, regions, roles []string, delay time.Duration) Observer {
	return func(ctx context.Context, from, to time.Time) ([]Observed, error) {
		if err := wait(ctx, time.Until(to.Add(delay))); err != nil {
			return nil, err
		}
		var out []Observed
		for _, region := range regions {
			client := cloudtrail.NewFromConfig(cfg, func(o *cloudtrail.Options) { o.Region = region })
			pages := cloudtrail.NewLookupEventsPaginator(client, &cloudtrail.LookupEventsInput{StartTime: &from, EndTime: aws.Time(to.Add(time.Minute))})
			for pages.HasMorePages() {
				page, err := pages.NextPage(ctx)
				if err != nil {
					return nil, fmt.Errorf("CloudTrail in %s: %w", region, err)
				}
				for i := range page.Events {
					e, err := trail.ParseEvent([]byte(aws.ToString(page.Events[i].CloudTrailEvent)))
					if errors.Is(err, trail.ErrNotAPICall) {
						continue
					}
					if err != nil {
						return nil, fmt.Errorf("CloudTrail in %s returned an event that cannot be read: %w", region, err)
					}
					if o, ok := fromTrail(k, &e, roles); ok {
						out = append(out, o)
					}
				}
			}
		}
		return out, nil
	}
}

// fromTrail converts an event of one of the roles.
func fromTrail(k *kb.KB, e *trail.Event, roles []string) (Observed, bool) {
	mine := false
	for _, role := range roles {
		f := trail.Filter{Role: role}
		mine = mine || f.Match(e)
	}
	if !mine || e.Via != "" {
		return Observed{}, false
	}
	o := Observed{Time: e.Time, Region: e.Region, Denied: e.Denied(), Action: strings.TrimSuffix(e.Source, ".amazonaws.com") + ":" + e.Name}
	if service, operation, ok := trail.Identify(k.Operations(), e); ok {
		o.Service, o.Operation = service, operation
		if action, ok := k.PrimaryAction(service, operation); ok {
			o.Action = action
		}
	}
	if _, global := k.GlobalEndpointFact(e.Host); global {
		// IAM could not deny this, but it is the dependency that SSC003 is
		// about.
		o.Host, o.GlobalEndpoint = e.Host, true
	}
	return o, true
}

// LocalEnv returns the environment of commands in a local drill. Credentials
// and settings of the user are taken out, and every way to the network leads
// to the gateway.
func LocalEnv(gateway, region string, extra map[string]string) []string {
	var out []string
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		upper := strings.ToUpper(name)
		if strings.HasPrefix(upper, "AWS_") || strings.HasSuffix(upper, "_PROXY") || strings.HasSuffix(upper, "_TOKEN") {
			continue
		}
		out = append(out, entry)
	}
	set := map[string]string{
		"AWS_ENDPOINT_URL": gateway, "AWS_ACCESS_KEY_ID": "test", "AWS_SECRET_ACCESS_KEY": "test",
		"AWS_REGION": region, "AWS_DEFAULT_REGION": region, "AWS_EC2_METADATA_DISABLED": "true", "AWS_PAGER": "",
		"AWS_CONFIG_FILE": os.DevNull, "AWS_SHARED_CREDENTIALS_FILE": os.DevNull, "AWS_MAX_ATTEMPTS": "2",
		"HTTP_PROXY": gateway, "HTTPS_PROXY": gateway, "NO_PROXY": "127.0.0.1,localhost",
		"http_proxy": gateway, "https_proxy": gateway, "no_proxy": "127.0.0.1,localhost",
	}
	for name, value := range set {
		out = append(out, name+"="+value)
	}
	for name, value := range extra {
		out = append(out, name+"="+value)
	}
	return out
}
