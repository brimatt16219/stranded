package code

import (
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
)

// Limits on what is read from one directory tree.
const (
	maxFile  = 1 << 20
	maxFiles = 5000
)

// extensions are the files that the front-ends can read.
var extensions = []string{".go", ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".java"}

// skipped directories hold other people's code or generated files.
var skipped = map[string]bool{"node_modules": true, "vendor": true, "cdk.out": true, "dist": true, "build": true, "target": true, "__pycache__": true, "site-packages": true}

// Tree is the source code under one directory, grouped by directory, because
// files of a directory share names.
type Tree struct {
	Dirs map[string][]*File
	// Warnings lists files that could not be analyzed.
	Warnings []string
}

// ParseTree reads every source file under a directory of a repository. It
// does not follow symbolic links.
func ParseTree(repo fs.FS, dir string) (*Tree, error) {
	t := &Tree{Dirs: map[string][]*File{}}
	count := 0
	err := fs.WalkDir(repo, dir, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		base := path.Base(name)
		if entry.IsDir() {
			if name != dir && (skipped[base] || (strings.HasPrefix(base, ".") && base != ".")) {
				return fs.SkipDir
			}
			return nil
		}
		ext := path.Ext(base)
		if !entry.Type().IsRegular() || !slices.Contains(extensions, ext) || strings.HasSuffix(base, ".d.ts") {
			return nil
		}
		if count++; count > maxFiles {
			t.warn(fmt.Sprintf("%s has more than %d source files, and the rest were not analyzed", dir, maxFiles))
			return fs.SkipAll
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Size() > maxFile {
			t.warn(fmt.Sprintf("%s is larger than %d bytes and was not analyzed", name, maxFile))
			return nil
		}
		src, err := fs.ReadFile(repo, name)
		if err != nil {
			return err
		}
		f, err := parse(name, ext, src)
		if err != nil {
			t.warn(fmt.Sprintf("%s was not analyzed: %v", name, err))
			return nil
		}
		t.Dirs[path.Dir(name)] = append(t.Dirs[path.Dir(name)], f)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return t, nil
}

func (t *Tree) warn(text string) {
	if !slices.Contains(t.Warnings, text) {
		t.Warnings = append(t.Warnings, text)
	}
}

// ParseFile reads one source file.
func ParseFile(repo fs.FS, name string) (*File, error) {
	info, err := fs.Stat(repo, name)
	if err != nil {
		return nil, err
	}
	if info.Size() > maxFile {
		return nil, fmt.Errorf("%s is larger than %d bytes", name, maxFile)
	}
	src, err := fs.ReadFile(repo, name)
	if err != nil {
		return nil, err
	}
	return parse(name, path.Ext(name), src)
}
