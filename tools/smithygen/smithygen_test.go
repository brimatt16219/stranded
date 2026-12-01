package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/brimatt16219/stranded/internal/opmap"
)

// model has an operation bound in each way Smithy allows, and one unbound.
const model = `{"smithy":"2.0","shapes":{
"n#Svc":{"type":"service",
  "operations":[{"target":"n#Direct"}],
  "resources":[{"target":"n#Res"}],
  "traits":{
    "aws.api#service":{"sdkId":"My Service","arnNamespace":"my","endpointPrefix":"my-ep","cloudTrailEventSource":"my.amazonaws.com"},
    "aws.auth#sigv4":{"name":"mysig"}}},
"n#Res":{"type":"resource",
  "put":{"target":"n#PutIt"},"create":{"target":"n#CreateIt"},"read":{"target":"n#ReadIt"},
  "update":{"target":"n#UpdateIt"},"delete":{"target":"n#DeleteIt"},"list":{"target":"n#ListIt"},
  "operations":[{"target":"n#InstanceOp"}],
  "collectionOperations":[{"target":"n#CollectionOp"}],
  "resources":[{"target":"n#Child"}]},
"n#Child":{"type":"resource","read":{"target":"n#ReadChild"},"resources":[{"target":"n#Res"}]},
"n#Direct":{"type":"operation","traits":{"aws.iam#iamAction":{"name":"Other","requiredActions":["z:B","a:A","z:B"]}}},
"n#PutIt":{"type":"operation","traits":{"aws.iam#iamAction":{"name":"PutIt"}}},
"n#CreateIt":{"type":"operation","traits":{"aws.api#controlPlane":{}}},
"n#ReadIt":{"type":"operation","traits":{"smithy.api#readonly":{},"aws.api#dataPlane":{}}},
"n#UpdateIt":{"type":"operation"},
"n#DeleteIt":{"type":"operation"},
"n#ListIt":{"type":"operation"},
"n#InstanceOp":{"type":"operation"},
"n#CollectionOp":{"type":"operation"},
"n#ReadChild":{"type":"operation"},
"n#Orphan":{"type":"operation"},
"n#Shape":{"type":"structure"}}}`

func TestParseModel(t *testing.T) {
	svc, unbound, err := parseModel([]byte(model))
	if err != nil {
		t.Fatal(err)
	}
	if svc.ID != "My Service" || svc.SigningName != "mysig" || svc.ARNNamespace != "my" ||
		svc.EndpointPrefix != "my-ep" || svc.EventSource != "my.amazonaws.com" {
		t.Errorf("service fields are wrong: %+v", svc)
	}
	if want := []string{"My Service.Orphan"}; !slices.Equal(unbound, want) {
		t.Errorf("unbound = %v, want %v", unbound, want)
	}

	names := make([]string, 0, len(svc.Operations))
	ops := map[string]opmap.Operation{}
	for _, op := range svc.Operations {
		names = append(names, op.Name)
		ops[op.Name] = op
	}
	want := []string{"CollectionOp", "CreateIt", "DeleteIt", "Direct", "InstanceOp", "ListIt", "PutIt", "ReadChild", "ReadIt", "UpdateIt"}
	if !slices.Equal(names, want) {
		t.Errorf("operations = %v, want %v", names, want)
	}
	if op := ops["Direct"]; op.IAMAction != "Other" || !slices.Equal(op.Requires, []string{"a:A", "z:B"}) {
		t.Errorf("Direct = %+v", op)
	}
	if op := ops["PutIt"]; op.IAMAction != "" {
		t.Errorf("an IAM action equal to the name was kept: %+v", op)
	}
	if op := ops["CreateIt"]; op.PlaneHint != opmap.PlaneControl || op.ReadOnly {
		t.Errorf("CreateIt = %+v", op)
	}
	if op := ops["ReadIt"]; op.PlaneHint != opmap.PlaneData || !op.ReadOnly {
		t.Errorf("ReadIt = %+v", op)
	}
	if op := ops["UpdateIt"]; op.PlaneHint != opmap.PlaneNone {
		t.Errorf("UpdateIt = %+v", op)
	}
}

func TestServicePlaneIsDefault(t *testing.T) {
	data := strings.Replace(model, `"aws.auth#sigv4"`, `"aws.api#controlPlane":{},"aws.auth#sigv4"`, 1)
	svc, _, err := parseModel([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range svc.Operations {
		want := opmap.PlaneControl
		if op.Name == "ReadIt" { // its own trait wins
			want = opmap.PlaneData
		}
		if op.PlaneHint != want {
			t.Errorf("%s plane = %q, want %q", op.Name, op.PlaneHint, want)
		}
	}
}

func TestParseModelErrors(t *testing.T) {
	replace := func(old, replacement string) string {
		if !strings.Contains(model, old) {
			t.Fatalf("model does not contain %q", old)
		}
		return strings.Replace(model, old, replacement, 1)
	}
	tests := []struct{ name, data, want string }{
		{"invalid JSON", "{", "unexpected end"},
		{"no service", `{"shapes":{}}`, "0 service shapes"},
		{"two services", replace(`"n#Shape":{"type":"structure"}`, `"n#Shape":{"type":"service"}`), "2 service shapes"},
		{"no SDK ID", replace(`"sdkId":"My Service",`, ""), "no SDK ID"},
		{"missing shape", replace(`"n#InstanceOp":{"type":"operation"},`, ""), "bound but not defined"},
		{"both planes", replace(`"aws.api#controlPlane":{}`, `"aws.api#controlPlane":{},"aws.api#dataPlane":{}`), "both plane traits"},
		{"no operations", `{"shapes":{"n#S":{"type":"service","traits":{"aws.api#service":{"sdkId":"X"}}}}}`, "no operations"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := parseModel([]byte(tt.data))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestAddAliases(t *testing.T) {
	tests := []struct {
		name      string
		aliases   map[string]string
		unmodeled []string
		want      []string
		wantErr   bool
	}{
		{"alias is added", map[string]string{"mine": "my-service"}, nil, []string{"mine"}, false},
		{"redundant alias is left out", map[string]string{"myservice": "my-service"}, nil, nil, false},
		{"listed unmodeled alias", map[string]string{"gone": "gone-service"}, []string{"gone"}, nil, false},
		{"unlisted unmodeled alias", map[string]string{"gone": "gone-service"}, nil, nil, true},
		{"stale unmodeled entry", map[string]string{"mine": "my-service"}, []string{"mine"}, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := &opmap.Service{ID: "My Service"}
			err := addAliases([]*opmap.Service{svc}, &pins{Aliases: tt.aliases, Unmodeled: tt.unmodeled})
			if (err != nil) != tt.wantErr {
				t.Fatalf("error = %v, want error %v", err, tt.wantErr)
			}
			if err == nil && !slices.Equal(svc.Aliases, tt.want) {
				t.Errorf("aliases = %v, want %v", svc.Aliases, tt.want)
			}
		})
	}
}

// checkout creates a git repository that holds one model, and pins for it.
func checkout(t *testing.T) (dir, pinsPath string) {
	t.Helper()
	dir = t.TempDir()
	file := filepath.Join(dir, "models", "my", "service", "2026-01-01", "my.json")
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(model), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"init", "--quiet"},
		{"-c", "core.autocrlf=false", "add", "."},
		{"-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "model"},
	} {
		if _, err := git(t.Context(), dir, args...); err != nil {
			t.Fatal(err)
		}
	}
	commit, err := git(t.Context(), dir, "rev-parse", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	return dir, writePins(t, commit)
}

func writePins(t *testing.T, commit string) string {
	t.Helper()
	source := opmap.Source{Repository: "https://example.invalid", Commit: commit, Retrieved: "2026-11-30"}
	data, err := json.Marshal(pins{Models: source, Botocore: source, Aliases: map[string]string{"mine": "my-service"}})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "pins.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRunWritesAndChecks(t *testing.T) {
	dir, pinsPath := checkout(t)
	out := filepath.Join(t.TempDir(), "operations.json")
	args := []string{"-models", dir, "-pins", pinsPath, "-out", out}
	var stdout bytes.Buffer

	if err := run(t.Context(), args, &stdout); err != nil {
		t.Fatal(err)
	}
	first, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	m, err := opmap.Parse(first)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := m.Service("mine"); !ok {
		t.Error("the generated map does not contain the alias")
	}
	if err := run(t.Context(), append(args, "-check"), &stdout); err != nil {
		t.Errorf("check failed right after writing: %v", err)
	}

	stale := append(slices.Clone(first), ' ')
	if err := os.WriteFile(out, stale, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(t.Context(), append(args, "-check"), &stdout); err == nil || !strings.Contains(err.Error(), "out of date") {
		t.Errorf("check of a stale file: error = %v", err)
	}
	after, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, stale) {
		t.Error("-check changed the file")
	}
}

func TestRunRefusesUnpinnedInputs(t *testing.T) {
	dir, pinsPath := checkout(t)
	out := filepath.Join(t.TempDir(), "operations.json")
	var stdout bytes.Buffer

	wrong := writePins(t, strings.Repeat("0", 40))
	err := run(t.Context(), []string{"-models", dir, "-pins", wrong, "-out", out}, &stdout)
	if err == nil || !strings.Contains(err.Error(), "want 0000") {
		t.Errorf("wrong commit: error = %v", err)
	}

	if err := os.WriteFile(filepath.Join(dir, "extra.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	err = run(t.Context(), []string{"-models", dir, "-pins", pinsPath, "-out", out}, &stdout)
	if err == nil || !strings.Contains(err.Error(), "local changes") {
		t.Errorf("dirty checkout: error = %v", err)
	}

	if err := run(t.Context(), nil, &stdout); err == nil || !strings.Contains(err.Error(), "-models is required") {
		t.Errorf("missing flag: error = %v", err)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Errorf("a refused run wrote output: %v", err)
	}
}

func TestGenerateWithoutModels(t *testing.T) {
	if _, err := generate(t.TempDir(), &pins{}); err == nil || !strings.Contains(err.Error(), "no models found") {
		t.Errorf("error = %v", err)
	}
}

func TestReadPinsErrors(t *testing.T) {
	tests := []struct{ name, data, want string }{
		{"unknown field", `{"modles":{}}`, "unknown field"},
		{"missing commit", `{"models":{"repository":"r","retrieved":"d"}}`, "needs a repository, commit and retrieval date"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "pins.json")
			if err := os.WriteFile(path, []byte(tt.data), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := readPins(path); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want it to contain %q", err, tt.want)
			}
		})
	}
}
