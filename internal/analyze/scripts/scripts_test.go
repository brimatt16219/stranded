package scripts

import (
	"flag"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/brimatt16219/stranded/internal/analyze/internal/describe"
)

var update = flag.Bool("update", false, "rewrite golden files")

func analyze(t *testing.T, text string, d Defaults) []string {
	t.Helper()
	b, operations, err := describe.Builder()
	if err != nil {
		t.Fatal(err)
	}
	compute := b.Compute("script", "s")
	(&Analyzer{Builder: b, Operations: operations}).Script(compute, "s.sh", []byte(text), 1, d)
	out, err := describe.Edges(b, compute)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestScript(t *testing.T) {
	text, err := os.ReadFile("testdata/promote.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !Tagged(text) || Tagged([]byte("echo ssc:recovery")) {
		t.Error("the recovery tag is only valid in a comment")
	}
	got := strings.Join(analyze(t, string(text), Defaults{}), "\n") + "\n"
	const golden = "testdata/promote.golden"
	if *update {
		if err := os.WriteFile(golden, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("edges differ from %s, run with -update and review:\n%s", golden, got)
	}
}

func TestCommands(t *testing.T) {
	tests := []struct {
		name, text string
		d          Defaults
		want       []string
	}{
		{"nothing", "echo hello\nls -la | grep aws\n", Defaults{}, nil},
		{"default region", "aws sqs send-message", Defaults{Region: "eu-west-1", HardCoded: true}, []string{"SQS/SendMessage :1 certain region=eu-west-1 hard-coded"}},
		{"region from the environment", "aws sqs send-message --region $AWS_REGION", Defaults{Region: "eu-west-1", HardCoded: true}, []string{"SQS/SendMessage :1 certain"}},
		{"region with equals sign", "aws sqs send-message --region=us-west-2", Defaults{}, []string{"SQS/SendMessage :1 certain region=us-west-2 hard-coded"}},
		{"variable set in the script", "R=us-west-2\naws sqs send-message --region \"${R}\"", Defaults{}, []string{"SQS/SendMessage :2 certain region=us-west-2 hard-coded"}},
		{"variable set by a command", "R=$(curl x)\naws sqs send-message --region $R", Defaults{}, []string{"SQS/SendMessage :2 certain"}},
		{"variable with default", "R=us-west-2\naws sqs send-message --region ${R:-x}", Defaults{}, []string{"SQS/SendMessage :2 certain"}},
		{"legacy sts", "aws sts get-caller-identity", Defaults{LegacySTS: true}, []string{"STS/GetCallerIdentity :1 certain global"}},
		{"regional sts", "aws sts get-caller-identity --endpoint-url https://sts.us-west-2.amazonaws.com", Defaults{}, []string{"STS/GetCallerIdentity :1 certain"}},
		{"scale to zero", "aws ecs update-service --desired-count 0", Defaults{}, []string{"ECS/UpdateService :1 certain"}},
		{"continuation", "aws sqs \\\n  send-message\naws sns publish", Defaults{}, []string{"SNS/Publish :3 certain", "SQS/SendMessage :1 certain"}},
		{"subshell and pipe", "(aws sns publish) | cat; { aws sqs send-message; }", Defaults{}, []string{"SNS/Publish :1 certain", "SQS/SendMessage :1 certain"}},
		{"path to the tool", "/usr/local/bin/aws sns publish\n./bin/terraform apply", Defaults{}, []string{"SNS/Publish :1 certain", "action:deploy:terraform apply :2 certain"}},
		{"other deployers", "cdk deploy --all\nsam deploy\npulumi up\ncdk synth\nsam build", Defaults{}, []string{"action:deploy:cdk deploy :1 certain", "action:deploy:pulumi up :3 certain", "action:deploy:sam deploy :2 certain"}},
		{"download", "aws s3 cp s3://b/k .\naws s3 sync . s3://b", Defaults{}, []string{"S3/GetObject :1 certain", "S3/PutObject :2 certain"}},
		{"dynamic tool", "$AWS sns publish\n\"$(which aws)\" sns publish", Defaults{}, nil},
		{"unterminated quote", "aws sns publish 'never closed", Defaults{}, []string{"SNS/Publish :1 certain"}},
		{"only aws", "aws\naws --version\naws help", Defaults{}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := analyze(t, tt.text, tt.d)
			if !slices.Equal(got, tt.want) {
				t.Errorf("edges = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestLargeScript(t *testing.T) {
	got := analyze(t, strings.Repeat("#", MaxScript+1), Defaults{})
	if len(got) != 1 || !strings.Contains(got[0], "larger than") {
		t.Errorf("edges = %q", got)
	}
}

// FuzzScript checks that no script panics or hangs.
func FuzzScript(f *testing.F) {
	text, err := os.ReadFile("testdata/promote.sh")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(string(text))
	f.Add("aws s3 mb\naws --region\naws s3 cp\nA=$\nB=${\naws $A ${B} --x=\n\\")
	f.Fuzz(func(t *testing.T, text string) {
		analyze(t, text, Defaults{})
	})
}
