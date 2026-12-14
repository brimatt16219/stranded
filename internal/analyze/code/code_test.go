package code

import (
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/brimatt16219/stranded/internal/graph"
	"github.com/brimatt16219/stranded/internal/kb"
	"github.com/brimatt16219/stranded/internal/opmap"
)

var update = flag.Bool("update", false, "rewrite golden files")

// calls analyzes a directory and describes every call edge on one line.
func calls(t *testing.T, repo fstest.MapFS, dir string) (out []string, tree *Tree) {
	t.Helper()
	k, err := kb.Load()
	if err != nil {
		t.Fatal(err)
	}
	operations, err := opmap.Load()
	if err != nil {
		t.Fatal(err)
	}
	if repo == nil {
		tree, err = ParseTree(os.DirFS("testdata"), dir)
	} else {
		tree, err = ParseTree(repo, dir)
	}
	if err != nil {
		t.Fatal(err)
	}
	b := graph.NewBuilder(k, operations)
	compute := b.Compute("lambda", "f")
	a := &Analyzer{Builder: b, Operations: operations}
	for _, files := range tree.Dirs {
		a.Files(compute, files)
	}
	g, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range g.From(compute) {
		c := e.Call
		line := fmt.Sprintf("%s %s:%d %s", strings.TrimPrefix(e.To, "operation:"), c.Site.File[strings.LastIndex(c.Site.File, "/")+1:], c.Site.Line, c.Confidence)
		if strings.HasPrefix(e.To, "unresolved:") {
			line = fmt.Sprintf("unresolved :%d %s", c.Site.Line, c.Detail)
		}
		if c.Region != "" {
			line += " region=" + c.Region
		}
		if c.GlobalEndpoint != "" {
			line += " global"
		}
		for _, key := range []string{"desired_capacity", "bucket"} {
			if v, ok := c.Properties[key]; ok {
				line += " " + key + "=" + v
			}
		}
		out = append(out, line)
	}
	slices.Sort(out)
	return out, tree
}

func TestLanguages(t *testing.T) {
	if !Available {
		t.Fatal("tests need a build with cgo")
	}
	for _, dir := range []string{"go", "python", "typescript", "java"} {
		t.Run(dir, func(t *testing.T) {
			got, tree := calls(t, nil, dir)
			text := strings.Join(got, "\n") + "\n"
			golden := "testdata/" + dir + ".golden"
			if *update {
				if err := os.WriteFile(golden, []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatal(err)
			}
			if text != string(want) {
				t.Errorf("calls differ from %s, run with -update and review:\n%s", golden, text)
			}
			if len(tree.Warnings) > 0 {
				t.Errorf("warnings = %q", tree.Warnings)
			}
			tagged := 0
			for _, files := range tree.Dirs {
				for _, f := range files {
					if f.Tagged {
						tagged++
					}
				}
			}
			if (tagged == 1) != (dir != "python") {
				t.Errorf("tagged files = %d", tagged)
			}
		})
	}
}

func TestNothingToFind(t *testing.T) {
	repo := fstest.MapFS{
		"a/x.py":              {Data: []byte("import requests\nclient = requests.Session()\nclient.get('https://example.com')\nd = {}\nd.update(a=1)\n")},
		"a/x.go":              {Data: []byte("package a\nimport \"example.com/route53\"\nfunc f() { c := route53.New(); c.GetChange() }\n")},
		"a/x.ts":              {Data: []byte("import { Thing } from 'other';\nconst c = new Thing({region: 'us-east-1'});\nc.send(new GetCommand({}));\n")},
		"a/X.java":            {Data: []byte("import software.amazon.awssdk.services.s3.model.PutObjectRequest;\nclass X { void f() { PutObjectRequest.builder().bucket(\"b\").build(); } }\n")},
		"a/broken.py":         {Data: []byte("def (((\n")},
		"a/node_modules/x.js": {Data: []byte("new (require('aws-sdk').S3)().listBuckets()")},
		"a/.hidden/x.py":      {Data: []byte("import boto3\nboto3.client('s3').list_buckets()\n")},
		"a/types.d.ts":        {Data: []byte("declare const x: number;")},
		"a/readme.md":         {Data: []byte("boto3.client('s3').list_buckets()")},
		"a/large.py":          {Data: []byte(strings.Repeat("#", maxFile+1))},
	}
	got, tree := calls(t, repo, "a")
	if len(got) != 0 {
		t.Errorf("calls = %q", got)
	}
	if len(tree.Warnings) != 1 || !strings.Contains(tree.Warnings[0], "large.py") {
		t.Errorf("warnings = %q", tree.Warnings)
	}
}

// TestHostileSourceIsSafe covers deep nesting, which recursive walks must
// survive.
func TestHostileSourceIsSafe(t *testing.T) {
	n := 200000
	repo := fstest.MapFS{
		"a/deep.py":   {Data: []byte("x = " + strings.Repeat("(", n) + "1" + strings.Repeat(")", n))},
		"a/deep.ts":   {Data: []byte("const x = " + strings.Repeat("[", n))},
		"a/deep.go":   {Data: []byte("package a\nvar x = " + strings.Repeat("f(", n))},
		"a/Deep.java": {Data: []byte("class A { int x = " + strings.Repeat("(", n) + "; }")},
		"a/chain.py":  {Data: []byte("import boto3\nc = boto3.client('s3')\nc" + strings.Repeat(".a()", 50000))},
		"a/loop.py":   {Data: []byte("a = b\nb = a\na.put_object()\n")},
	}
	start := time.Now()
	_, tree := calls(t, repo, "a")
	if took := time.Since(start); took > 60*time.Second {
		t.Errorf("took %s", took)
	}
	if len(tree.Warnings) != 4 {
		t.Errorf("warnings = %q, want one per deeply nested file", tree.Warnings)
	}
}

func TestParseFile(t *testing.T) {
	f, err := ParseFile(os.DirFS("testdata"), "python/app.py")
	if err != nil || f.Lang != "python" || len(f.Stmts) == 0 {
		t.Errorf("file = %+v, %v", f, err)
	}
	if _, err := ParseFile(os.DirFS("testdata"), "none.py"); err == nil {
		t.Error("a missing file was accepted")
	}
}
