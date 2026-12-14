// Package rules finds violations of static stability in a dependency graph.
// Rules are pure functions of the graph, the knowledge base, the
// configuration and the drill history.
package rules

import "github.com/brimatt16219/stranded/internal/severity"

// Rule describes one rule of the catalog.
type Rule struct {
	ID       string
	Name     string
	Severity severity.Severity
	// Summary says when the rule fires.
	Summary string
	Fix     string
	// Sources are IDs of knowledge base sources that support the rule.
	Sources []string
	// Example is a short piece of code or configuration that violates the
	// rule, and Better one that does not.
	Example, Better string
}

// Catalog lists the rules in order. SSC000 is not in the spec's catalog: it
// reports calls that could not be resolved, which must not be dropped.
var Catalog = []Rule{
	{
		ID: "SSC000", Name: "Unresolved call", Severity: severity.Info,
		Summary: "A recovery path makes a call that static analysis could not identify, for example because the operation is chosen at run time.",
		Fix:     "Make the call explicit, or compare with CloudTrail logs to see what it does.",
		Example: "getattr(client, operation_name)()",
		Better:  "client.update_routing_control_state(...)",
	},
	{
		ID: "SSC001", Name: "Global control plane on recovery path", Severity: severity.Error,
		Summary: "A recovery path calls a control-plane operation of a global service, or an operation that depends on a control plane in another region.",
		Fix:     "Pre-create the resources and move the change out of the recovery path.",
		Sources: []string{"global-services", "partitional-practices"},
		Example: "aws iam create-role --role-name failover-emergency ...",
		Better:  "Create the role ahead of time, and only assume it during recovery.",
	},
	{
		ID: "SSC002", Name: "DNS edit for failover", Severity: severity.Error,
		Summary: "Failover is done by changing Route 53 records instead of data-plane mechanisms.",
		Fix:     "Use Route 53 failover records with health checks, or ARC routing controls.",
		Sources: []string{"partitional-practices"},
		Example: "route53.change_resource_record_sets(HostedZoneId=zone, ChangeBatch=flip)",
		Better:  "cloudwatch.put_metric_data(...)  # a health check on an alarm moves traffic",
	},
	{
		ID: "SSC003", Name: "Global endpoint", Severity: severity.Error,
		Summary: "Code or configuration on a recovery path uses a global endpoint, such as sts.amazonaws.com.",
		Fix:     "Use regional STS endpoints and regional sign-in.",
		Sources: []string{"endpoint-practices"},
		Example: `boto3.client("sts", endpoint_url="https://sts.amazonaws.com")`,
		Better:  `boto3.client("sts", region_name=os.environ["AWS_REGION"])`,
	},
	{
		ID: "SSC004", Name: "Scale-up needs control plane", Severity: severity.Warning,
		Summary: "Recovery creates capacity instead of using capacity that is already there.",
		Fix:     "Pre-provision standby capacity in the failover region.",
		Sources: []string{"static-stability"},
		Example: "autoscaling.set_desired_capacity(AutoScalingGroupName=name, DesiredCapacity=4)",
		Better:  "Keep the standby group at the size it needs to take the traffic.",
	},
	{
		ID: "SSC005", Name: "Deploy during recovery", Severity: severity.Warning,
		Summary: "A recovery path runs a deployment, such as terraform apply, cdk deploy or a CloudFormation update.",
		Fix:     "Keep failover independent of deployments: deploy before, not during.",
		Sources: []string{"static-stability", "partitional-practices"},
		Example: "terraform apply -auto-approve",
		Better:  "aws cloudwatch put-metric-data ...  # only flip the failover signal",
	},
	{
		ID: "SSC006", Name: "Single-region dependency", Severity: severity.Error,
		Summary: "A recovery path depends on a KMS key, secret, bucket, table or repository that does not exist in every operating region.",
		Fix:     "Replicate the resource to the failover region.",
		Sources: []string{"static-stability"},
		Example: `resource "aws_dynamodb_table" "payments" { ... }  # no replica`,
		Better:  `resource "aws_dynamodb_table" "payments" { replica { region_name = "us-west-2" } }`,
	},
	{
		ID: "SSC007", Name: "Single-region service", Severity: severity.Error,
		Summary: "A recovery path calls a service that AWS offers in one region only.",
		Fix:     "Remove the service from the recovery path.",
		Sources: []string{"global-services"},
		Example: "aws ce get-cost-and-usage ...",
		Better:  "Do not call billing or marketplace services during recovery.",
	},
	{
		ID: "SSC008", Name: "Hard-coded region", Severity: severity.Warning,
		Summary: "Code on a recovery path hard-codes a region or a regional endpoint instead of using the operating region.",
		Fix:     "Read the region from configuration.",
		Sources: []string{"endpoint-practices"},
		Example: `boto3.client("dynamodb", region_name="us-east-1")`,
		Better:  `boto3.client("dynamodb", region_name=os.environ["AWS_REGION"])`,
	},
	{
		ID: "SSC009", Name: "Recovery role too broad or too narrow", Severity: severity.Warning,
		Summary: "The recovery role cannot perform the data-plane calls that the path makes, or can perform control-plane actions that the path does not make.",
		Fix:     "Use the least-privilege policy that ssc policy generates from the graph.",
		Sources: []string{"partitional-practices"},
		Example: `{"Effect": "Allow", "Action": "iam:*", "Resource": "*"}`,
		Better:  `{"Effect": "Allow", "Action": ["cloudwatch:PutMetricData"], "Resource": "*"}`,
	},
	{
		ID: "SSC010", Name: "Bucket name dependency", Severity: severity.Warning,
		Summary: "Recovery creates an S3 bucket with a fixed name.",
		Fix:     "Pre-create buckets, and never depend on a specific name being available.",
		Sources: []string{"global-services"},
		Example: "aws s3 mb s3://payments-failover",
		Better:  "Create the bucket ahead of time in the failover region.",
	},
	{
		ID: "SSC011", Name: "Undeclared recovery code", Severity: severity.Info,
		Summary: "Code or a resource is tagged ssc:recovery, but no declared recovery path runs it.",
		Fix:     "Declare it in ssc.yaml, or remove the tag.",
		Example: "# ssc:recovery  (in a script that no path lists)",
		Better:  "recovery_paths: [{name: failover, runs: [{script: ops/promote.sh}]}]",
	},
	{
		ID: "SSC012", Name: "Unverified path", Severity: severity.Info,
		Summary: "A recovery path has no passing blackout drill in the last 90 days.",
		Fix:     "Run ssc drill.",
		Example: "A path that was never drilled.",
		Better:  "ssc drill --local regional-failover",
	},
}

// ByID returns the rule with an ID.
func ByID(id string) (Rule, bool) {
	for _, r := range Catalog {
		if r.ID == id {
			return r, true
		}
	}
	return Rule{}, false
}
