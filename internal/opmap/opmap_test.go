package opmap

import (
	"strings"
	"testing"
)

func load(t *testing.T) *Map {
	t.Helper()
	m, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestLookup(t *testing.T) {
	m := load(t)
	tests := []struct {
		name, service, operation, wantService, wantOperation string
	}{
		{"go", "route53", "ChangeResourceRecordSets", "Route 53", "ChangeResourceRecordSets"},
		{"java", "route53", "changeResourceRecordSets", "Route 53", "ChangeResourceRecordSets"},
		{"typescript", "route-53", "ChangeResourceRecordSets", "Route 53", "ChangeResourceRecordSets"},
		{"python", "route53", "change_resource_record_sets", "Route 53", "ChangeResourceRecordSets"},
		{"cli", "route53", "change-resource-record-sets", "Route 53", "ChangeResourceRecordSets"},
		{"acronym in python", "rds", "promote_read_replica_db_cluster", "RDS", "PromoteReadReplicaDBCluster"},
		{"digit in python", "s3", "list_objects_v2", "S3", "ListObjectsV2"},
		{"irregular python name", "storagegateway", "create_cached_iscsi_volume", "Storage Gateway", "CreateCachediSCSIVolume"},
		{"boto3 alias", "stepfunctions", "start_execution", "SFN", "StartExecution"},
		{"java package", "sfn", "startExecution", "SFN", "StartExecution"},
		{"boto3 elbv2", "elbv2", "describe_target_health", "Elastic Load Balancing v2", "DescribeTargetHealth"},
		{"go elbv2", "elasticloadbalancingv2", "DescribeTargetHealth", "Elastic Load Balancing v2", "DescribeTargetHealth"},
		{"classic elb stays separate", "elb", "describe_instance_health", "Elastic Load Balancing", "DescribeInstanceHealth"},
		{"operation ending in command", "ssm", "SendCommand", "SSM", "SendCommand"},
		{"routing control", "route53-recovery-cluster", "update_routing_control_state", "Route53 Recovery Cluster", "UpdateRoutingControlState"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, ok := m.Service(tt.service)
			if !ok {
				t.Fatalf("service %q not found", tt.service)
			}
			if s.ID != tt.wantService {
				t.Errorf("service = %q, want %q", s.ID, tt.wantService)
			}
			op, ok := s.Operation(tt.operation)
			if !ok {
				t.Fatalf("operation %q not found", tt.operation)
			}
			if op.Name != tt.wantOperation {
				t.Errorf("operation = %q, want %q", op.Name, tt.wantOperation)
			}
		})
	}
}

func TestLookupMisses(t *testing.T) {
	m := load(t)
	for _, name := range []string{"", "-", "route", "not-a-service", "sdb"} {
		if s, ok := m.Service(name); ok {
			t.Errorf("Service(%q) = %s, want none", name, s.ID)
		}
	}
	s, ok := m.Service("s3")
	if !ok {
		t.Fatal("s3 not found")
	}
	for _, name := range []string{"", "ListObjectsV3", "ListObject", "meta"} {
		if op, ok := s.Operation(name); ok {
			t.Errorf("Operation(%q) = %s, want none", name, op.Name)
		}
	}
}

func TestModelFacts(t *testing.T) {
	m := load(t)
	lambda, ok := m.Service("lambda")
	if !ok {
		t.Fatal("lambda not found")
	}
	invoke, ok := lambda.Operation("Invoke")
	if !ok || invoke.IAMAction != "InvokeFunction" {
		t.Errorf("Invoke = %+v, want IAM action InvokeFunction", invoke)
	}

	found := false
	for _, s := range m.EventSource("states.amazonaws.com") {
		found = found || s.ID == "SFN"
	}
	if !found {
		t.Error("states.amazonaws.com does not resolve to SFN")
	}
	if got := m.EventSource("nothing.amazonaws.com"); got != nil {
		t.Errorf("unknown event source resolved to %v", got)
	}
}

// TestEveryNameResolvesToItself covers all operations, not only samples.
func TestEveryNameResolvesToItself(t *testing.T) {
	m := load(t)
	count := 0
	for _, want := range m.Services {
		for _, name := range append([]string{want.ID}, want.Aliases...) {
			if got, ok := m.Service(name); !ok || got != want {
				t.Errorf("Service(%q) does not return %s", name, want.ID)
			}
		}
		for i := range want.Operations {
			name := want.Operations[i].Name
			if got, ok := want.Operation(name); !ok || got.Name != name {
				t.Errorf("%s.Operation(%q) = %q", want.ID, name, got.Name)
			}
			count++
		}
	}
	if len(m.Services) < 400 || count < 20000 {
		t.Errorf("map has %d services and %d operations, which is too few to be complete", len(m.Services), count)
	}
}

func TestParseErrors(t *testing.T) {
	service := func(id, ops string) string {
		return `{"id":"` + id + `","operations":[` + ops + `]}`
	}
	file := func(services ...string) string {
		return `{"services":[` + strings.Join(services, ",") + `]}`
	}
	tests := []struct{ name, data, want string }{
		{"invalid JSON", `{`, "parse operation map"},
		{"services that collide", file(service("Route 53", ""), service("route-53", "")), "names both"},
		{"alias that collides", file(service("A", ""), `{"id":"B","aliases":["a"],"operations":[]}`), "names both"},
		{"operations that collide", file(service("A", `{"name":"GetX"},{"name":"getx"}`)), "same key"},
		{"service without a key", file(service("--", "")), "no letters or digits"},
		{"operation without a key", file(service("A", `{"name":"_"}`)), "no letters or digits"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.data))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestKey(t *testing.T) {
	tests := map[string]string{
		"Route 53":              "route53",
		"describe_db_instances": "describedbinstances",
		"DescribeDBInstances":   "describedbinstances",
		"elbv2":                 "elbv2",
		"École":                 "cole",
		"":                      "",
	}
	for in, want := range tests {
		if got := Key(in); got != want {
			t.Errorf("Key(%q) = %q, want %q", in, got, want)
		}
	}
}

func BenchmarkParse(b *testing.B) {
	for b.Loop() {
		if _, err := Parse(embedded); err != nil {
			b.Fatal(err)
		}
	}
}
