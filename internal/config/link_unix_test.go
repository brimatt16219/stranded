//go:build unix

package config

import (
	"os"
	"path/filepath"
	"testing"
)

// TestLinksCannotLeaveTheDirectory needs symbolic links, which Windows allows
// only to privileged users.
func TestLinksCannotLeaveTheDirectory(t *testing.T) {
	dir := repo(t)
	script := filepath.Join(dir, "ops", "promote-replica.sh")
	outside := filepath.Join(t.TempDir(), "outside.sh")
	write(t, outside, "x")
	if err := os.Remove(script); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, script); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(filepath.Join(dir, FileName)); err == nil {
		t.Error("loaded although a script is a link to a file outside")
	}
}
