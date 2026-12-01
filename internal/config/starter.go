package config

import (
	"bytes"
	"fmt"
	"strings"

	"go.yaml.in/yaml/v3"
)

const starterHead = `# Configuration for ssc, which finds control-plane dependencies on recovery
# paths. Paths are relative to this file and use forward slashes.

# The oldest acceptable knowledge base.
minimum_kb_version: %s

# The lowest severity that makes a scan fail: info, warning or error.
fail_on: warning

# What to analyze, as detected by ssc init.
`

const starterPaths = `
# Regions the system runs in. Recovery paths can list their own.
operating_regions: []

# What runs to restore service during an incident. Everything else counts as
# normal operation, where control-plane calls are fine. Example:
#
# recovery_paths:
#   - name: regional-failover
#     triggers: ["alarm: api-5xx-high"]
#     runs:
#       - lambda: failover-orchestrator
#         code: services/failover
#       - stepfunction: drain-and-promote
#       - workflow: .github/workflows/emergency-deploy.yml
#       - script: ops/promote-replica.sh
#     roles: ["arn:aws:iam::123456789012:role/failover"]
#     operating_regions: [us-east-1, us-west-2]
`

const starterTail = `recovery_paths: []

# Accounts where blackout drills may run. Never list a production account.
sandbox_accounts: []

# Changes to rule severities, for example SSC004: error.
severity_overrides: {}

# Accepted findings. Each needs a reason, which appears in reports. Example:
#
# suppressions:
#   - rule: SSC004
#     path: regional-failover
#     target: ops/promote-replica.sh
#     justification: Standby capacity is approved for the next quarter.
#     expires: 2027-03-31
suppressions: []

# Directories with custom Rego rules.
rego_dirs: []
`

// Starter returns a commented ssc.yaml for a repository.
func Starter(d *Detected, kbVersion string) ([]byte, error) {
	var b bytes.Buffer
	fmt.Fprintf(&b, starterHead, kbVersion)
	inputs, err := marshal(map[string]Inputs{"inputs": d.Inputs})
	if err != nil {
		return nil, err
	}
	b.Write(inputs)
	b.WriteString(starterPaths)
	if len(d.Candidates) > 0 {
		b.WriteString("#\n# These files have names that suggest recovery. Declare them if they are:\n#\n")
		list, err := marshal(d.Candidates)
		if err != nil {
			return nil, err
		}
		for line := range strings.Lines(string(list)) {
			b.WriteString("#       " + line)
		}
	}
	b.WriteString(starterTail)
	// A starter that ssc itself refuses would be a bug.
	if _, err := Parse(b.Bytes()); err != nil {
		return nil, fmt.Errorf("starter configuration: %w", err)
	}
	return b.Bytes(), nil
}

func marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
