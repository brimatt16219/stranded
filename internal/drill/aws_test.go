package drill

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
)

// serve starts a server that stands for AWS or GitHub.
func serve(t *testing.T, handler http.HandlerFunc) (aws.Config, string) {
	t.Helper()
	s := httptest.NewServer(handler)
	t.Cleanup(s.Close)
	cfg, err := LoadAWS(t.Context(), "us-west-2", s.URL)
	if err != nil {
		t.Fatal(err)
	}
	cfg.RetryMaxAttempts = 1
	return cfg, s.URL
}

func reply(w http.ResponseWriter, text string) { _, _ = io.WriteString(w, text) }

func TestInvokeFunction(t *testing.T) {
	var payload string
	cfg, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		payload = string(data)
		if strings.Contains(r.URL.Path, "broken") {
			w.Header().Set("X-Amz-Function-Error", "Unhandled")
		}
		if strings.Contains(r.URL.Path, "missing") {
			w.WriteHeader(http.StatusNotFound)
		}
		reply(w, "{}")
	})
	if o, err := InvokeFunction(cfg, "good", `{"a":1}`)(t.Context()); err != nil || !o.Succeeded || payload != `{"a":1}` {
		t.Errorf("good = %+v, %v, payload %q", o, err, payload)
	}
	if o, err := InvokeFunction(cfg, "broken", "")(t.Context()); err != nil || o.Succeeded || payload != "{}" {
		t.Errorf("broken = %+v, %v", o, err)
	}
	if _, err := InvokeFunction(cfg, "missing", "")(t.Context()); err == nil {
		t.Error("a missing function was invoked")
	}
}

func TestStartStateMachine(t *testing.T) {
	for final, want := range map[string]bool{"SUCCEEDED": true, "FAILED": false, "TIMED_OUT": false} {
		polls := 0
		cfg, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/x-amz-json-1.0")
			if strings.HasSuffix(r.Header.Get("X-Amz-Target"), "StartExecution") {
				reply(w, `{"executionArn":"arn:x","startDate":1}`)
				return
			}
			status := "RUNNING"
			if polls++; polls > 2 {
				status = final
			}
			reply(w, fmt.Sprintf(`{"executionArn":"arn:x","stateMachineArn":"arn:m","status":%q,"startDate":1}`, status))
		})
		o, err := StartStateMachine(cfg, "arn:m", "")(t.Context())
		if err != nil || o.Succeeded != want || polls != 3 {
			t.Errorf("%s = %+v, %v after %d polls", final, o, err, polls)
		}
	}
}

func TestDispatchWorkflow(t *testing.T) {
	old := GitHubURL
	defer func() { GitHubURL = old }()
	for conclusion, want := range map[string]bool{"success": true, "failure": false} {
		polls, dispatched := 0, false
		_, GitHubURL = serve(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer secret" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/repos/o/r/actions/workflows/go.yml/dispatches":
				var in struct{ Ref string }
				if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Ref != "main" {
					t.Errorf("dispatch = %+v, %v", in, err)
				}
				dispatched = true
				w.WriteHeader(http.StatusNoContent)
			case dispatched && r.URL.Path == "/repos/o/r/actions/workflows/go.yml/runs":
				if polls++; polls < 3 {
					reply(w, `{"workflow_runs":[{"status":"in_progress"}]}`)
					return
				}
				reply(w, fmt.Sprintf(`{"workflow_runs":[{"status":"completed","conclusion":%q}]}`, conclusion))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		})
		if o, err := DispatchWorkflow("o/r", "go.yml", "main", "secret")(t.Context()); err != nil || o.Succeeded != want {
			t.Errorf("%s = %+v, %v", conclusion, o, err)
		}
		if _, err := DispatchWorkflow("o/r", "go.yml", "main", "wrong")(t.Context()); err == nil || strings.Contains(err.Error(), "wrong") {
			t.Errorf("a wrong token: %v", err)
		}
	}
	if _, err := DispatchWorkflow("o/r", "go.yml", "main", "")(t.Context()); err == nil {
		t.Error("a workflow was dispatched without a token")
	}
}

// TestHelperProcess is not a test. Command runs this binary as a program.
func TestHelperProcess(*testing.T) {
	switch os.Getenv("SSC_HELPER") {
	case "ok":
		fmt.Println("helper output")
		os.Exit(0)
	case "fail":
		os.Exit(3)
	case "hang":
		time.Sleep(time.Minute)
	}
}

func TestCommand(t *testing.T) {
	self := []string{os.Args[0], "-test.run=TestHelperProcess"}
	env := func(mode string) []string { return append(os.Environ(), "SSC_HELPER="+mode) }
	var out bytes.Buffer
	if o, err := Command([][]string{self, self}, t.TempDir(), env("ok"), &out)(t.Context()); err != nil || !o.Succeeded || strings.Count(out.String(), "helper output") != 2 {
		t.Errorf("ok = %+v, %v, output %q", o, err, out.String())
	}
	if o, err := Command([][]string{self, self}, t.TempDir(), env("fail"), io.Discard)(t.Context()); err != nil || o.Succeeded || strings.Count(o.Detail, "ended with 3") != 2 {
		t.Errorf("fail = %+v, %v", o, err)
	}
	if _, err := Command([][]string{{"ssc-no-such-program"}}, t.TempDir(), nil, io.Discard)(t.Context()); err == nil {
		t.Error("a missing program ran")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := Command([][]string{self}, t.TempDir(), env("hang"), io.Discard)(ctx); err == nil || time.Since(start) > 20*time.Second {
		t.Errorf("hang: %v after %s", err, time.Since(start))
	}
}

func TestSignals(t *testing.T) {
	polls := 0
	_, address := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		if polls++; polls < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	})
	if o, err := HealthCheck(address)(t.Context()); err != nil || !o.Succeeded || polls != 3 {
		t.Errorf("health check = %+v, %v after %d polls", o, err, polls)
	}
	_, down := serve(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) })
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if o, err := HealthCheck(down)(ctx); err == nil || o.Succeeded {
		t.Errorf("a service that is down = %+v, %v", o, err)
	}
}

// fakeIAM answers the IAM and STS requests of a drill.
type fakeIAM struct {
	roles    map[string]bool
	policies map[string]string
}

func (f *fakeIAM) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	data, _ := io.ReadAll(r.Body)
	form, _ := url.ParseQuery(string(data))
	role := form.Get("RoleName")
	missing := func() {
		w.WriteHeader(http.StatusNotFound)
		reply(w, `<ErrorResponse><Error><Type>Sender</Type><Code>NoSuchEntity</Code><Message>none</Message></Error></ErrorResponse>`)
	}
	switch action := form.Get("Action"); {
	case action == "GetCallerIdentity":
		reply(w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>000000000000</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`)
	case !f.roles[role]:
		missing()
	case action == "GetRole":
		reply(w, `<GetRoleResponse><GetRoleResult><Role><RoleName>x</RoleName></Role></GetRoleResult></GetRoleResponse>`)
	case action == "PutRolePolicy":
		f.policies[role] = form.Get("PolicyDocument")
		reply(w, `<PutRolePolicyResponse></PutRolePolicyResponse>`)
	case f.policies[role] == "":
		missing()
	case action == "GetRolePolicy":
		reply(w, `<GetRolePolicyResponse><GetRolePolicyResult><RoleName>x</RoleName><PolicyName>p</PolicyName><PolicyDocument>{}</PolicyDocument></GetRolePolicyResult></GetRolePolicyResponse>`)
	case action == "DeleteRolePolicy":
		delete(f.policies, role)
		reply(w, `<DeleteRolePolicyResponse></DeleteRolePolicyResponse>`)
	}
}

func TestIAMRoles(t *testing.T) {
	f := &fakeIAM{roles: map[string]bool{"failover": true}, policies: map[string]string{}}
	cfg, _ := serve(t, f.ServeHTTP)
	r := NewRoles(cfg)
	ctx := t.Context()
	has := func(want bool) {
		t.Helper()
		if got, err := r.HasPolicy(ctx, "failover", PolicyName); err != nil || got != want {
			t.Errorf("HasPolicy = %v, %v", got, err)
		}
	}
	has(false)
	if err := r.PutPolicy(ctx, "failover", PolicyName, "{}"); err != nil {
		t.Fatal(err)
	}
	has(true)
	for range 2 { // Deleting what is gone is no error.
		if err := r.DeletePolicy(ctx, "failover", PolicyName); err != nil {
			t.Fatal(err)
		}
	}
	has(false)
	if _, err := r.HasPolicy(ctx, "nobody", PolicyName); err == nil {
		t.Error("a missing role looks like a role without the policy")
	}
	if id, err := NewAccount(cfg).ID(ctx); err != nil || id != "000000000000" {
		t.Errorf("account = %q, %v", id, err)
	}
}

func TestAccountTag(t *testing.T) {
	cfg, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		if !strings.Contains(string(data), "NextToken") {
			reply(w, `{"Tags":[{"Key":"other","Value":"x"}],"NextToken":"2"}`)
			return
		}
		reply(w, `{"Tags":[{"Key":"ssc:sandbox","Value":"true"}]}`)
	})
	a := NewAccount(cfg)
	if v, err := a.Tag(t.Context(), "123456789012", SandboxTag); err != nil || v != "true" {
		t.Errorf("tag = %q, %v", v, err)
	}
	if v, err := a.Tag(t.Context(), "123456789012", "missing"); err != nil || v != "" {
		t.Errorf("missing tag = %q, %v", v, err)
	}
}

func TestExperiments(t *testing.T) {
	status := "running"
	stopped := 0
	cfg, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		one := fmt.Sprintf(`{"id":"EXP1","state":{"status":%q}}`, status)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/experiments":
			reply(w, `{"experiments":[`+one+`,{"id":"EXP0","state":{"status":"completed"}}]}`)
		case r.Method == http.MethodDelete:
			stopped++
			status = "stopped"
			reply(w, `{"experiment":`+one+`}`)
		default:
			reply(w, `{"experiment":`+one+`}`)
		}
	})
	e := NewExperiments(cfg)
	if id, err := e.Start(t.Context(), "EXT1"); err != nil || id != "EXP1" {
		t.Errorf("start = %q, %v", id, err)
	}
	if ids, err := e.Running(t.Context(), "EXT1"); err != nil || len(ids) != 1 || ids[0] != "EXP1" {
		t.Errorf("running = %v, %v", ids, err)
	}
	for range 2 { // Stopping what has stopped is no error.
		if err := e.Stop(t.Context(), "EXP1"); err != nil {
			t.Error(err)
		}
	}
	if stopped != 1 {
		t.Errorf("stopped %d times", stopped)
	}
}

func TestTrailObserver(t *testing.T) {
	event := func(role, source, name, extra string) string {
		inner := fmt.Sprintf(`{"eventTime":"2026-12-16T10:00:00Z","eventSource":"%s.amazonaws.com","eventName":%q,"awsRegion":"us-east-1"%s,"userIdentity":{"sessionContext":{"sessionIssuer":{"arn":%q}}}}`, source, name, extra, role)
		data, err := json.Marshal(map[string]string{"CloudTrailEvent": inner})
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	requests := 0
	cfg, _ := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		reply(w, `{"Events":[`+strings.Join([]string{
			event(role, "iam", "CreateRole", `,"errorCode":"AccessDenied"`),
			event(role, "sts", "GetCallerIdentity", `,"tlsDetails":{"clientProvidedHostHeader":"sts.amazonaws.com"}`),
			event("arn:aws:iam::123456789012:role/other", "iam", "DeleteRole", ""),
			`{"CloudTrailEvent":"{}"}`,
		}, ",")+`]}`)
	})
	now := time.Now().UTC()
	calls, err := TrailObserver(cfg, load(t), []string{"us-west-2", "us-east-1"}, []string{role}, 0)(t.Context(), now.Add(-time.Minute), now)
	if err != nil || requests != 2 || len(calls) != 4 {
		t.Fatalf("calls = %+v, %v after %d requests", calls, err, requests)
	}
	broken, _ := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		reply(w, `{"Events":[{"CloudTrailEvent":"{\"eventName\":"}]}`)
	})
	if got, err := TrailObserver(broken, load(t), []string{"us-west-2"}, []string{role}, 0)(t.Context(), now.Add(-time.Minute), now); err == nil {
		t.Errorf("an unreadable event was dropped without a word: %+v", got)
	}
	if !calls[0].Denied || calls[0].Action != "iam:CreateRole" || calls[1].Denied || !calls[1].GlobalEndpoint {
		t.Errorf("calls = %+v", calls)
	}
}
