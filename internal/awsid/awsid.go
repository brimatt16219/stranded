// Package awsid recognizes AWS identifiers.
package awsid

import "regexp"

var (
	region  = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-\d$`)
	account = regexp.MustCompile(`^\d{12}$`)
	roleARN = regexp.MustCompile(`^arn:aws:iam::\d{12}:role/([A-Za-z0-9+=,.@_/-]+/)?[A-Za-z0-9+=,.@_-]{1,64}$`)
)

// IsRegion reports whether s has the form of a region name, such as us-east-1.
func IsRegion(s string) bool { return region.MatchString(s) }

// IsAccount reports whether s is a 12-digit account ID.
func IsAccount(s string) bool { return account.MatchString(s) }

// IsRoleARN reports whether s is the ARN of an IAM role in the aws partition.
func IsRoleARN(s string) bool { return roleARN.MatchString(s) }
