// Package kbdata embeds the knowledge base files.
package kbdata

import "embed"

// AWS holds the files under kb/aws.
//
//go:embed aws
var AWS embed.FS
