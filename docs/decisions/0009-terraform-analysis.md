# ADR-0009: How Terraform is read

- Status: Accepted
- Date: 2026-11-30

## Context

Plans hold resolved values. They leave out `locals`, and every place in the source. HCL files have both, but not values that only a plan resolves. Rules need resources in a form that does not depend on Terraform, because CloudFormation comes next. Both inputs come from the analyzed repository and may be hostile.

## Decision

1. `internal/infra` is a model of resources that no tool owns. `internal/analyze/terraform` turns plans and HCL into it.
2. With a plan, values come from the plan. References and places are added from the HCL directories in the configuration, matched by address. Without a plan, HCL stands alone.
3. The region of a resource is its `region` argument, which version 6 of the provider added, or else that of its provider, or else that in its ARN. Otherwise it is unknown.
4. A replicable resource lists the regions it exists in and whether that list is complete. A value that is not known makes it incomplete. It never counts as "not replicated".
5. References are followed through locals, variables and module outputs. Attributes that matter only for deployment, such as the bucket that holds the code, are not followed.
6. A recovery path depends on what its functions refer to while they run, including through the policies of their roles.
7. Without a plan, HCL evaluation knows literals, variable defaults, locals and seven functions that only combine their arguments. Loops, other functions and everything else are unknown. Attributes of resources become placeholders, so that documents built with `jsonencode` keep their shape.
8. Environment variables and other free-form values are never copied into the model's properties or the graph, because plans contain them in clear text.
9. What cannot be read is a warning, never silence: modules from a registry, files that are too large, runs that match no resource.
10. Limits are checked on tokens before parsing, because the HCL parser and evaluator overflow the stack on deeply nested input, which ends the process. The limits are 256 KiB, 100 open brackets, 2,000 operators and 200 template directives per file, and 1,000 module calls.

## Alternatives considered

Running Terraform was rejected, because a scan must not execute code from the repository or contact providers. Evaluating every Terraform function was rejected, because some read files and some produce very large values.

## Consequences

- In a plan alone, references through locals are missing. Configure `inputs.terraform` as well.
- A resource created with `count` or `for_each` is one resource in HCL and several in a plan.
- The content of `aws_iam_policy_document` is known only from a plan.
- The plan fixture in the tests was written by hand, because Terraform is not installed on the build machine. The 22 plans in the test data of `terraform-json` also load. Section 15 uses real plans of the demo stack.
