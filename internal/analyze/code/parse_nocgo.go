//go:build !cgo

package code

import "errors"

// Available says whether this build can parse source code.
const Available = false

// parse fails in builds without cgo, which the tree-sitter parsers need.
func parse(string, string, []byte) (*File, error) {
	return nil, errors.New("this build of ssc cannot analyze source code: build it with cgo")
}
