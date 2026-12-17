package config

import (
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/brimatt16219/stranded/internal/awsid"
)

// DefaultDrillTimeout is how long a recovery path may take in a drill.
const DefaultDrillTimeout = 15 * time.Minute

// Drill says how a blackout drill runs a recovery path.
type Drill struct {
	Trigger Trigger `yaml:"trigger,omitempty"`
	Success Success `yaml:"success,omitempty"`
	// Region is where the trigger and the alarm are. It defaults to the last
	// operating region, which is usually the standby.
	Region string `yaml:"region,omitempty"`
	// Timeout limits the recovery, as a duration such as 15m.
	Timeout string `yaml:"timeout,omitempty"`
	// FISTemplate is an experiment template of the Fault Injection Service
	// that runs during the drill.
	FISTemplate string `yaml:"fis_template,omitempty"`
	// Local says how to run the path against LocalStack.
	Local Local `yaml:"local,omitempty"`
}

// Trigger starts the recovery. At most one kind is set.
type Trigger struct {
	// Lambda is the name or ARN of a function to invoke.
	Lambda string `yaml:"lambda,omitempty"`
	// StepFunction is the ARN of a state machine to start.
	StepFunction string `yaml:"stepfunction,omitempty"`
	// Workflow is the file name of a GitHub Actions workflow to dispatch, in
	// Repository ("owner/name") at Ref.
	Workflow   string `yaml:"workflow,omitempty"`
	Repository string `yaml:"repository,omitempty"`
	Ref        string `yaml:"ref,omitempty"`
	// Command is a program with its arguments, run next to ssc.yaml.
	Command []string `yaml:"command,omitempty"`
	// Payload is the JSON input of a function or a state machine.
	Payload string `yaml:"payload,omitempty"`
}

// Success is a signal besides the status of the trigger itself.
type Success struct {
	// URL must answer with a status of 2xx.
	URL string `yaml:"url,omitempty"`
	// Alarm is a CloudWatch alarm that must be in the state OK.
	Alarm string `yaml:"alarm,omitempty"`
}

// Local runs commands in place of deployed functions.
type Local struct {
	Commands [][]string        `yaml:"commands,omitempty"`
	Env      map[string]string `yaml:"env,omitempty"`
}

// Limit returns the timeout of a drill.
func (d *Drill) Limit() time.Duration {
	if v, err := time.ParseDuration(d.Timeout); err == nil {
		return v
	}
	return DefaultDrillTimeout
}

// DrillRegion returns where the drill of a path runs.
func (c *Config) DrillRegion(p *RecoveryPath) string {
	if p.Drill != nil && p.Drill.Region != "" {
		return p.Drill.Region
	}
	regions := c.Regions(p)
	return regions[len(regions)-1]
}

var (
	stateMachineARN = regexp.MustCompile(`^arn:aws:states:[a-z0-9-]+:\d{12}:stateMachine:[A-Za-z0-9_-]{1,80}$`)
	repository      = regexp.MustCompile(`^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$`)
	workflowFile    = regexp.MustCompile(`^[A-Za-z0-9._-]+\.ya?ml$`)
	envName         = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

func (p *problems) trigger(at string, d *Drill) {
	t := &d.Trigger
	kinds := 0
	for _, set := range []bool{t.Lambda != "", t.StepFunction != "", t.Workflow != "", len(t.Command) > 0} {
		if set {
			kinds++
		}
	}
	if kinds > 1 {
		p.addf("%s.trigger: needs at most one of lambda, stepfunction, workflow or command", at)
	}
	if kinds == 0 && len(d.Local.Commands) == 0 {
		p.addf("%s: needs a trigger, or local commands", at)
	}
	if t.StepFunction != "" && !stateMachineARN.MatchString(t.StepFunction) {
		p.addf("%s.trigger.stepfunction: %q is not the ARN of a state machine", at, t.StepFunction)
	}
	if t.Workflow != "" && (!workflowFile.MatchString(t.Workflow) || !repository.MatchString(t.Repository) || t.Ref == "") {
		p.addf("%s.trigger: a workflow needs its file name, a repository such as owner/name, and a ref", at)
	}
	if t.Workflow == "" && (t.Repository != "" || t.Ref != "") {
		p.addf("%s.trigger: repository and ref belong to a workflow", at)
	}
}

func (p *problems) drill(at string, d *Drill) {
	p.trigger(at, d)
	if d.Region != "" && !awsid.IsRegion(d.Region) {
		p.addf("%s.region: %q is not a region", at, d.Region)
	}
	if d.Timeout != "" {
		if v, err := time.ParseDuration(d.Timeout); err != nil || v < time.Second || v > 6*time.Hour {
			p.addf("%s.timeout: %q is not a duration between 1s and 6h", at, d.Timeout)
		}
	}
	if d.Success.URL != "" {
		u, err := url.Parse(d.Success.URL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
			p.addf("%s.success.url: %q is not an http or https address without credentials", at, d.Success.URL)
		}
	}
	for i, command := range append([][]string{d.Trigger.Command}, d.Local.Commands...) {
		if (i > 0 && len(command) == 0) || (len(command) > 0 && strings.TrimSpace(command[0]) == "") {
			p.addf("%s: a command is empty", at)
		}
	}
	for name := range d.Local.Env {
		// The drill sets these itself, so that nothing can leave LocalStack.
		upper := strings.ToUpper(name)
		if !envName.MatchString(name) || strings.HasPrefix(upper, "AWS_") || strings.HasSuffix(upper, "_PROXY") {
			p.addf("%s.local.env: %q cannot be set, because the drill controls AWS and proxy settings", at, name)
		}
	}
}
