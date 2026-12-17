package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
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
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/brimatt16219/stranded/internal/drill"
)

// stack stands for LocalStack. It keeps the policies of one role.
type stack struct {
	mu       sync.Mutex
	policies map[string]string
	// seen lists the actions that arrived, and during the policy that was
	// attached when the recovery called SQS.
	seen   []string
	during string
}

func (s *stack) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, _ := io.ReadAll(r.Body)
	form, _ := url.ParseQuery(string(data))
	action := form.Get("Action") + r.Header.Get("X-Amz-Target")
	s.seen = append(s.seen, action)
	name := form.Get("PolicyName")
	write := func(text string) { _, _ = io.WriteString(w, text) } //nolint:gosec // The client is the test.
	switch action {
	case "GetCallerIdentity":
		write(`<GetCallerIdentityResponse><GetCallerIdentityResult><Account>000000000000</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`)
	case "GetRole":
		write(`<GetRoleResponse><GetRoleResult><Role><RoleName>x</RoleName></Role></GetRoleResult></GetRoleResponse>`)
	case "PutRolePolicy":
		s.policies[name] = form.Get("PolicyDocument")
		write(`<PutRolePolicyResponse></PutRolePolicyResponse>`)
	case "GetRolePolicy", "DeleteRolePolicy":
		if s.policies[name] == "" {
			w.WriteHeader(http.StatusNotFound)
			write(`<ErrorResponse><Error><Code>NoSuchEntity</Code></Error></ErrorResponse>`)
			return
		}
		if action == "DeleteRolePolicy" {
			delete(s.policies, name)
		}
		write(`<` + action + `Response><` + action + `Result></` + action + `Result></` + action + `Response>`)
	case "AmazonSQS.SendMessage":
		s.during = s.policies[drill.PolicyName]
		w.Header().Set("Content-Type", "application/x-amz-json-1.0")
		write(`{"MessageId":"1"}`)
	default:
		w.WriteHeader(http.StatusNotImplemented)
	}
}

// TestRecoveryProcess is not a test. The drill runs this binary as the
// recovery. It uses the AWS SDK with nothing but the environment.
func TestRecoveryProcess(*testing.T) {
	mode := os.Getenv("SSC_RECOVERY")
	if mode == "" {
		return
	}
	if mode == "hang" {
		fmt.Fprintln(os.Stderr, "recovery started")
		time.Sleep(time.Minute)
	}
	ctx := context.Background()
	cfg, err := awsconfig.LoadDefaultConfig(ctx)
	if err == nil {
		_, err = sqs.NewFromConfig(cfg).SendMessage(ctx, &sqs.SendMessageInput{QueueUrl: aws.String("http://127.0.0.1/q"), MessageBody: aws.String("x")})
	}
	if err == nil && mode == "broken" {
		_, denied := iam.NewFromConfig(cfg).CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String("x"), AssumeRolePolicyDocument: aws.String("{}")})
		_, global := sts.NewFromConfig(cfg, func(o *sts.Options) { o.BaseEndpoint = aws.String("https://sts.amazonaws.com") }).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
		err = errors.Join(denied, global)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "recovery failed:", err)
		os.Exit(1)
	}
	os.Exit(0)
}

func drillRepo(t *testing.T, mode string) (file string, s *stack, endpoint string) {
	t.Helper()
	// The test must not depend on the credentials of whoever runs it.
	t.Setenv("AWS_CONFIG_FILE", os.DevNull)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", os.DevNull)
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	command, err := json.Marshal([]string{os.Args[0], "-test.run=TestRecoveryProcess"})
	if err != nil {
		t.Fatal(err)
	}
	file = filepath.Join(t.TempDir(), "ssc.yaml")
	text := fmt.Sprintf(`operating_regions: [us-east-1, us-west-2]
recovery_paths:
  - name: failover
    runs: [{lambda: f}]
    roles: ["arn:aws:iam::123456789012:role/failover"]
    drill: {timeout: 60s, local: {commands: [%s], env: {SSC_RECOVERY: %s}}}
  - name: undrilled
    runs: [{lambda: g}]
`, command, mode)
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	s = &stack{policies: map[string]string{}}
	server := httptest.NewServer(s)
	t.Cleanup(server.Close)
	return file, s, server.URL
}

func TestLocalDrill(t *testing.T) {
	for mode, want := range map[string]int{"fixed": 0, "broken": 2} {
		t.Run(mode, func(t *testing.T) {
			file, s, endpoint := drillRepo(t, mode)
			code, stdout, stderr := runCLI(t, "drill", "failover", "--local", "--config", file, "--endpoint", endpoint)
			if code != want {
				t.Fatalf("code = %d, want %d\nstdout: %s\nstderr: %s", code, want, stdout, stderr)
			}
			if !strings.Contains(s.during, "iam:*") {
				t.Errorf("the blackout was not attached during the recovery: %q", s.during)
			}
			if len(s.policies) != 0 {
				t.Errorf("policies are left: %v", s.policies)
			}
			records, err := filepath.Glob(filepath.Join(filepath.Dir(file), ".ssc", "drills", "*.json"))
			if err != nil || len(records) != 1 {
				t.Fatalf("records = %v, %v", records, err)
			}
			data, err := os.ReadFile(records[0])
			if err != nil {
				t.Fatal(err)
			}
			var r struct {
				Passed bool
				Mode   string
				Denied []struct{ Name string }
			}
			if err := json.Unmarshal(data, &r); err != nil {
				t.Fatal(err)
			}
			if r.Passed != (want == 0) || r.Mode != "local" {
				t.Errorf("report = %+v", r)
			}
			if mode == "broken" {
				if len(r.Denied) != 2 || r.Denied[0].Name != "IAM CreateRole" || r.Denied[1].Name != "connection to sts.amazonaws.com" {
					t.Errorf("denied = %+v", r.Denied)
				}
			} else if len(r.Denied) != 0 {
				t.Errorf("denied = %+v", r.Denied)
			}
			// The record decides about SSC012 in the next scan.
			_, report, _ := runCLI(t, "scan", "--config", file, "--format", "json")
			if got := strings.Contains(report, "recovery path failover has no passing"); got != (want != 0) {
				t.Errorf("SSC012 for the drilled path = %v", got)
			}
		})
	}
}

// TestInterruptedDrill presses Ctrl+C in the middle of a recovery.
func TestInterruptedDrill(t *testing.T) {
	file, s, endpoint := drillRepo(t, "hang")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stderr := &watcher{text: "recovery started", found: cancel}
	code := Run(ctx, NewRootCommand(), []string{"drill", "failover", "--local", "--config", file, "--endpoint", endpoint}, io.Discard, stderr)
	if code != 70 || !strings.Contains(stderr.String(), "interrupted") {
		t.Errorf("code = %d, stderr = %q", code, stderr.String())
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.policies) != 0 {
		t.Errorf("policies are left after an interrupt: %v", s.policies)
	}
	if !strings.Contains(strings.Join(s.seen, " "), "PutRolePolicy") {
		t.Error("the blackout was never applied")
	}
	if _, stdout, _ := runCLI(t, "drill", "cleanup", "--config", file); !strings.Contains(stdout, "nothing to clean up") {
		t.Errorf("cleanup = %q", stdout)
	}
}

// watcher calls a function when a text has been written to it.
type watcher struct {
	mu    sync.Mutex
	buf   strings.Builder
	text  string
	found func()
}

func (w *watcher) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf.Write(p)
	if strings.Contains(w.buf.String(), w.text) {
		w.found()
	}
	return len(p), nil
}

func (w *watcher) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

func TestDrillCleanup(t *testing.T) {
	file, s, endpoint := drillRepo(t, "fixed")
	role := "arn:aws:iam::123456789012:role/failover"
	s.policies[drill.PolicyName] = "{}"
	s.policies["mine"] = "{}"
	// A drill refuses to start while a blackout is in place.
	if code, _, stderr := runCLI(t, "drill", "failover", "--local", "--config", file, "--endpoint", endpoint); code != 3 || !strings.Contains(stderr, "cleanup") {
		t.Errorf("drill with a leftover: code = %d, stderr = %q", code, stderr)
	}
	// With a record of a killed drill, no more is needed.
	state := drill.NewStateFile(filepath.Dir(file))
	if err := state.Save(&drill.State{Roles: []string{role}, Policy: drill.PolicyName, Endpoint: endpoint, Region: "us-west-2"}); err != nil {
		t.Fatal(err)
	}
	if code, stdout, stderr := runCLI(t, "drill", "cleanup", "--config", file); code != 0 || !strings.Contains(stdout, "removed the blackout") {
		t.Errorf("cleanup: code = %d, stdout = %q, stderr = %q", code, stdout, stderr)
	}
	if _, left := s.policies[drill.PolicyName]; left || s.policies["mine"] == "" {
		t.Errorf("policies = %v, want only mine", s.policies)
	}
	// Without a record, the role can be named.
	s.policies[drill.PolicyName] = "{}"
	if code, _, stderr := runCLI(t, "drill", "cleanup", "--config", file, "--local", "--endpoint", endpoint, "--role", role); code != 0 || len(s.policies) != 1 {
		t.Errorf("cleanup of a role: code = %d, stderr = %q, policies = %v", code, stderr, s.policies)
	}
	// Naming a role does not throw away the record about another one.
	if err := state.Save(&drill.State{Roles: []string{role + "-west"}, Policy: drill.PolicyName, Endpoint: endpoint, Region: "us-west-2"}); err != nil {
		t.Fatal(err)
	}
	if code, stdout, _ := runCLI(t, "drill", "cleanup", "--config", file, "--local", "--endpoint", endpoint, "--role", role); code != 0 || !strings.Contains(stdout, "still there") {
		t.Errorf("cleanup next to a record: code = %d, stdout = %q", code, stdout)
	}
	if _, err := state.Load(); err != nil {
		t.Errorf("the record about another role is gone: %v", err)
	}
	if code, _, _ := runCLI(t, "drill", "cleanup", "--config", file, "--role", "failover"); code != 64 {
		t.Errorf("cleanup of a name: code = %d", code)
	}
}

func TestDrillRefusals(t *testing.T) {
	file, s, endpoint := drillRepo(t, "fixed")
	tests := []struct {
		name string
		args []string
		code int
		want string
	}{
		{"real drill without the flag", []string{"failover", "--account", "123456789012"}, 3, "--i-understand-this-is-a-sandbox"},
		{"real drill without an account", []string{"failover", "--i-understand-this-is-a-sandbox"}, 3, "--account"},
		{"unknown path", []string{"nope", "--local"}, 64, "no recovery path"},
		{"no settings", []string{"undrilled", "--local"}, 3, "no drill settings"},
		{"endpoint of AWS", []string{"failover", "--local", "--endpoint", "https://iam.amazonaws.com"}, 64, "not on this machine"},
		{"local with an account", []string{"failover", "--local", "--endpoint", endpoint, "--account", "123456789012"}, 64, "never touches an AWS account"},
		{"no path", nil, 64, "accepts 1 arg"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, _, stderr := runCLI(t, append([]string{"drill", "--config", file}, tt.args...)...)
			if code != tt.code || !strings.Contains(stderr, tt.want) {
				t.Errorf("code = %d, stderr = %q", code, stderr)
			}
		})
	}
	if strings.Contains(strings.Join(s.seen, " "), "PutRolePolicy") {
		t.Error("a refused drill changed a role")
	}
}
