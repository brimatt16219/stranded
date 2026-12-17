//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/sqs"

	"github.com/brimatt16219/stranded/internal/cli"
	"github.com/brimatt16219/stranded/internal/drill"
)

// TestRecoveryProcess is not a test. Drills run this binary as the recovery.
func TestRecoveryProcess(t *testing.T) {
	mode := os.Getenv("SSC_RECOVERY")
	if mode == "" {
		return
	}
	ctx := context.Background()
	cfg, err := awsconfig.LoadDefaultConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sqs.NewFromConfig(cfg).ListQueues(ctx, &sqs.ListQueuesInput{}); err != nil {
		t.Fatal(err)
	}
	switch mode {
	case "broken":
		if _, err := iam.NewFromConfig(cfg).ListRoles(ctx, &iam.ListRolesInput{}); err != nil {
			t.Fatal(err)
		}
	case "hang":
		fmt.Fprintln(os.Stderr, "recovery started")
		time.Sleep(time.Minute)
	}
}

// TestDrill covers apply, trigger, observe and cleanup on LocalStack,
// including an interrupt in the middle.
func TestDrill(t *testing.T) {
	const name = "ssc-integration"
	cfg, err := drill.LoadAWS(t.Context(), "us-west-2", endpoint)
	if err != nil {
		t.Fatal(err)
	}
	client := iam.NewFromConfig(cfg)
	_, err = client.CreateRole(t.Context(), &iam.CreateRoleInput{
		RoleName: aws.String(name), AssumeRolePolicyDocument: aws.String(`{"Version":"2012-10-17","Statement":[]}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := client.DeleteRole(context.WithoutCancel(t.Context()), &iam.DeleteRoleInput{RoleName: aws.String(name)}); err != nil {
			t.Errorf("the role could not be deleted, so something is left on it: %v", err)
		}
	})

	for mode, want := range map[string]int{"fixed": 0, "broken": 2, "hang": 70} {
		t.Run(mode, func(t *testing.T) {
			command, err := json.Marshal([]string{os.Args[0], "-test.run=TestRecoveryProcess"})
			if err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(t.TempDir(), "ssc.yaml")
			text := fmt.Sprintf(`operating_regions: [us-east-1, us-west-2]
recovery_paths:
  - name: failover
    runs: [{lambda: f}]
    roles: ["arn:aws:iam::000000000000:role/%s"]
    drill: {timeout: 50s, local: {commands: [%s], env: {SSC_RECOVERY: %s}}}
`, name, command, mode)
			if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			out := &output{onStart: func() {
				// The blackout is really there while the recovery runs.
				if _, err := client.GetRolePolicy(t.Context(), &iam.GetRolePolicyInput{RoleName: aws.String(name), PolicyName: aws.String(drill.PolicyName)}); err != nil {
					t.Errorf("no blackout during the recovery: %v", err)
				}
				cancel()
			}}
			code := cli.Run(ctx, cli.NewRootCommand(), []string{"drill", "failover", "--local", "--config", file, "--endpoint", endpoint}, io.Discard, out)
			if code != want {
				t.Errorf("code = %d, want %d: %s", code, want, out.text())
			}
			left, err := client.ListRolePolicies(t.Context(), &iam.ListRolePoliciesInput{RoleName: aws.String(name)})
			if err != nil || len(left.PolicyNames) != 0 {
				t.Errorf("policies are left: %v, %v", left, err)
			}
			if _, err := drill.NewStateFile(filepath.Dir(file)).Load(); err == nil {
				t.Error("the cleanup record is left")
			}
		})
	}
}

// output calls onStart once the recovery says that it runs.
type output struct {
	mu      sync.Mutex
	buf     strings.Builder
	onStart func()
	started bool
}

func (o *output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.buf.Write(p)
	if !o.started && strings.Contains(o.buf.String(), "recovery started") {
		o.started = true
		o.onStart()
	}
	return len(p), nil
}

func (o *output) text() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.buf.String()
}
