package awsid

import "testing"

func TestIdentifiers(t *testing.T) {
	tests := []struct {
		name  string
		check func(string) bool
		valid []string
		wrong []string
	}{
		{
			"region", IsRegion,
			[]string{"us-east-1", "ap-southeast-7", "us-gov-west-1", "il-central-1"},
			[]string{"", "us-east", "us-east-1a", "US-EAST-1", "us-east-1\n", "aws-global", "*"},
		},
		{
			"account", IsAccount,
			[]string{"123456789012", "000000000000"},
			[]string{"", "12345678901", "1234567890123", "12345678901a", "*", "123456789012\n"},
		},
		{
			"role", IsRoleARN,
			[]string{"arn:aws:iam::123456789012:role/failover", "arn:aws:iam::123456789012:role/ops/team/failover-role"},
			[]string{
				"", "failover", "arn:aws:iam::123456789012:user/me", "arn:aws:iam::123456789012:role/",
				"arn:aws:iam::*:role/failover", "arn:aws:iam::123456789012:role/*", "arn:aws:iam::123456789012:role/*/failover", "arn:aws-cn:iam::123456789012:role/failover",
				"arn:aws:sts::123456789012:assumed-role/failover/session", "arn:aws:iam::123456789012:role/a b",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, s := range tt.valid {
				if !tt.check(s) {
					t.Errorf("%q was refused", s)
				}
			}
			for _, s := range tt.wrong {
				if tt.check(s) {
					t.Errorf("%q was accepted", s)
				}
			}
		})
	}
}
