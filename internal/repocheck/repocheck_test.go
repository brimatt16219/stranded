// Package repocheck tests the repository itself against the writing and
// credential rules in spec section 9.
package repocheck

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The patterns are assembled from parts so that this file does not match them.
var (
	emDash      = string(rune(0x2014))
	credentials = regexp.MustCompile(
		`(AKIA|ASIA)[0-9A-Z]{16}` +
			`|BEGIN [A-Z ]*PRIVATE` + ` KEY` +
			`|(?i:aws_secret_access_key["']?\s*[:=]\s*["']?[A-Za-z0-9/+]{40})` +
			`|gh[pousr]_[A-Za-z0-9]{36}`)
	stubs = regexp.MustCompile(`\b(TO` + `DO|FIX` + `ME|XX` + `X)\b`)
	links = regexp.MustCompile(`[^\\]\]\(([^)\s]+)\)`)
)

func violations(name string, content []byte) []string {
	var found []string
	if bytes.Contains(content, []byte("\r")) {
		found = append(found, "carriage return")
	}
	if bytes.Contains(content, []byte(emDash)) {
		found = append(found, "em dash")
	}
	if credentials.Match(content) {
		found = append(found, "possible credential")
	}
	// Documents may name the rule against stub markers. Code may not use them.
	if filepath.Ext(name) != ".md" && stubs.Match(content) {
		found = append(found, "stub marker")
	}
	return found
}

// files returns tracked and new files, as absolute paths.
func files(t *testing.T) []string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "git", "ls-files", "-z", "--cached", "--others", "--exclude-standard")
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git ls-files: %v", err)
	}
	var paths []string
	for name := range strings.SplitSeq(strings.TrimRight(string(out), "\x00"), "\x00") {
		paths = append(paths, filepath.Join(root, filepath.FromSlash(name)))
	}
	return paths
}

func TestRepository(t *testing.T) {
	binary := map[string]bool{".png": true, ".ico": true, ".gz": true, ".zip": true}
	for _, path := range files(t) {
		if binary[filepath.Ext(path)] {
			continue
		}
		content, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			continue // deleted in the working tree, not yet staged
		}
		if err != nil {
			t.Errorf("read %s: %v", path, err)
			continue
		}
		for _, v := range violations(path, content) {
			t.Errorf("%s: %s", path, v)
		}
		if filepath.Ext(path) == ".md" {
			checkLinks(t, path, content)
		}
	}
}

func checkLinks(t *testing.T, path string, content []byte) {
	t.Helper()
	for _, match := range links.FindAllSubmatch(content, -1) {
		target, _, _ := strings.Cut(string(match[1]), "#")
		if target == "" || strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") {
			continue
		}
		// A rooted link in a page of the docs site leads to another page of the
		// site, which may be generated. The tests of tools/docsgen check those.
		if strings.HasPrefix(target, "/") && strings.Contains(filepath.ToSlash(path), "/docs/site/") {
			continue
		}
		if _, err := os.Stat(filepath.Join(filepath.Dir(path), target)); err != nil {
			t.Errorf("%s: broken link %s: %v", path, target, err)
		}
	}
}

// TestViolations proves that the checks can fail.
func TestViolations(t *testing.T) {
	tests := []struct {
		name, file, content, want string
	}{
		{"clean", "a.go", "package a\n", ""},
		{"carriage return", "a.md", "a\r\n", "carriage return"},
		{"em dash", "a.md", "a" + emDash + "b", "em dash"},
		{"access key", "a.tf", "AKIA" + strings.Repeat("A", 16), "possible credential"},
		{"secret key", "a.env", "aws_secret_access_key = " + strings.Repeat("a", 40), "possible credential"},
		{"private key", "a.txt", "-----BEGIN RSA PRIVATE" + " KEY-----", "possible credential"},
		{"github token", "a.yml", "ghp_" + strings.Repeat("a", 36), "possible credential"},
		{"stub in code", "a.go", "// TO" + "DO: later", "stub marker"},
		{"stub named in a document", "a.md", "No TO" + "DO stubs", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := strings.Join(violations(tt.file, []byte(tt.content)), ","); got != tt.want {
				t.Errorf("violations = %q, want %q", got, tt.want)
			}
		})
	}
}
