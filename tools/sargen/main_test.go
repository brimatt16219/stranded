package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/brimatt16219/stranded/internal/kb"
)

const s3 = `{"Name":"s3","Actions":[
 {"Name":"GetObject","Annotations":{"Properties":{"IsDataPlane":true}}},
 {"Name":"PutObject","Annotations":{"Properties":{"IsDataPlane":true}}},
 {"Name":"PutObjectAcl","Annotations":{"Properties":{"IsDataPlane":false}}},
 {"Name":"ListBucket","Annotations":{"Properties":{"IsDataPlane":true}}},
 {"Name":"CreateBucket","Annotations":{"Properties":{"IsDataPlane":false}}},
 {"Name":"DeleteBucket"}],
"Operations":[
 {"Name":"GetObject","AuthorizedActions":[{"Name":"GetObject","Service":"s3"}],"SDK":[{"Name":"s3","Method":"get_object"}]},
 {"Name":"PutObject","AuthorizedActions":[{"Name":"PutObjectAcl","Service":"s3"},{"Name":"PutObject","Service":"s3"},{"Name":"PutObject","Service":"s3"}],"SDK":[{"Name":"s3","Method":"put_object"}]},
 {"Name":"ListObjectsV2","AuthorizedActions":[{"Name":"ListBucket","Service":"s3"}],"SDK":[{"Name":"s3","Method":"list_objects_v2"}]},
 {"Name":"HeadObject","AuthorizedActions":[{"Name":"GetObject","Service":"s3"},{"Name":"PutObjectAcl","Service":"s3"}],"SDK":[{"Name":"s3","Method":"head_object"}]},
 {"Name":"CreateBucket","AuthorizedActions":[{"Name":"CreateBucket","Service":"s3"}],"SDK":[{"Name":"s3","Method":"create_bucket"}]},
 {"Name":"DeleteBucket","SDK":[{"Name":"s3","Method":"delete_bucket"}]},
 {"Name":"Gone","AuthorizedActions":[{"Name":"GetObject","Service":"s3"}],"SDK":[{"Name":"s3","Method":"no_such_method"},{"Name":"nope","Method":"x"}]}]}`

// A second file that describes the same operation differently.
const other = `{"Name":"other","Actions":[],"Operations":[
 {"Name":"GetBucketAcl","AuthorizedActions":[{"Name":"GetBucketAcl","Service":"other"}],"SDK":[{"Name":"s3","Method":"get_bucket_acl"}]},
 {"Name":"CreateBucket","AuthorizedActions":[{"Name":"Make","Service":"other"}],"SDK":[{"Name":"s3","Method":"create_bucket"}]}]}`

func generate(t *testing.T, files map[string]string) (a *kb.Authorization, message string) {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(t.TempDir(), "out.json")
	var stdout bytes.Buffer
	if err := run([]string{"-dir", dir, "-retrieved", "2026-11-30", "-out", out}, &stdout); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	a = &kb.Authorization{}
	if err := json.Unmarshal(data, a); err != nil {
		t.Fatal(err)
	}
	return a, stdout.String()
}

func TestCondense(t *testing.T) {
	a, stdout := generate(t, map[string]string{"s3.json": s3})
	got := a.Services["S3"]
	if got == nil || got.Prefix != "s3" {
		t.Fatalf("S3 = %+v", got)
	}
	tests := []struct {
		operation string
		want      kb.OperationAuthorization
	}{
		{"GetObject", kb.OperationAuthorization{Data: true}},
		{"PutObject", kb.OperationAuthorization{Data: true, Actions: []string{"s3:PutObject", "s3:PutObjectAcl"}}},
		{"ListObjectsV2", kb.OperationAuthorization{Data: true, Actions: []string{"s3:ListBucket"}}},
		// No action has its name, and not every action is marked.
		{"HeadObject", kb.OperationAuthorization{Actions: []string{"s3:GetObject", "s3:PutObjectAcl"}}},
	}
	for _, tt := range tests {
		op := got.Operations[tt.operation]
		if op.Data != tt.want.Data || !slices.Equal(op.Actions, tt.want.Actions) {
			t.Errorf("%s = %+v, want %+v", tt.operation, op, tt.want)
		}
	}
	if _, listed := got.Operations["CreateBucket"]; listed || slices.Contains(got.Unknown, "CreateBucket") {
		t.Error("CreateBucket needs no entry, because the default is right")
	}
	for _, name := range []string{"DeleteBucket", "GetBucketAcl"} {
		if !slices.Contains(got.Unknown, name) {
			t.Errorf("%s has no stated actions but is not unknown", name)
		}
	}
	for _, name := range []string{"s3.no_such_method", "nope.x"} {
		if !strings.Contains(stdout, name) {
			t.Errorf("%s was dropped without a message: %q", name, stdout)
		}
	}
}

func TestDisagreementIsUnknown(t *testing.T) {
	a, _ := generate(t, map[string]string{"s3.json": s3, "other.json": other})
	got := a.Services["S3"]
	if !slices.Contains(got.Unknown, "CreateBucket") {
		t.Error("two files disagree about CreateBucket, so it must be unknown")
	}
	if got.Prefix != "s3" {
		t.Errorf("prefix = %q, want the most common one", got.Prefix)
	}
	if op := got.Operations["GetBucketAcl"]; !slices.Equal(op.Actions, []string{"other:GetBucketAcl"}) {
		t.Errorf("GetBucketAcl = %+v", op)
	}
}

func TestSnapshotDependsOnContent(t *testing.T) {
	first, _ := generate(t, map[string]string{"s3.json": s3})
	again, _ := generate(t, map[string]string{"s3.json": s3})
	changed, _ := generate(t, map[string]string{"s3.json": s3 + "\n"})
	if first.Snapshot != again.Snapshot {
		t.Error("the same files have different snapshots")
	}
	if first.Snapshot == changed.Snapshot {
		t.Error("different files have the same snapshot")
	}
}

func TestRunErrors(t *testing.T) {
	write := func(content string) string {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "a.json"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"no directory", nil, "-dir is required"},
		{"no date", []string{"-dir", t.TempDir()}, "-retrieved"},
		{"no files", []string{"-dir", t.TempDir(), "-retrieved", "2026-11-30"}, "no JSON files"},
		{"invalid JSON", []string{"-dir", write("{"), "-retrieved", "2026-11-30"}, "a.json"},
		{"no name", []string{"-dir", write("{}"), "-retrieved", "2026-11-30"}, "no service name"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout bytes.Buffer
			if err := run(tt.args, &stdout); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want it to contain %q", err, tt.want)
			}
		})
	}
}
