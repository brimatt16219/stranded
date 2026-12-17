# Demo: Larkspur Payments

Larkspur Payments is a fictional company with a payments API in two AWS regions. The demo has two variants of the same system. In `broken`, failover needs control planes that can be down during the outage. In `fixed`, it does not.

| Step of the failover | Broken | Finding | Fixed |
| --- | --- | --- | --- |
| Move traffic | Rewrites a Route 53 record | SSC001, SSC002 | Publishes a metric. An alarm, a health check and failover records do the rest |
| Find out the account | Global STS endpoint | SSC003 | Regional STS endpoint |
| Add workers | Scales a group up from zero | SSC004 | The standby group already has its size |
| Emergency workflow | Runs `terraform apply` | SSC005 | Publishes the same metric |
| Data | Table and KMS key in one region | SSC006 | Global table and multi-Region key |
| Emergency role | Created by a script | SSC001 | Exists already |
| Region | `us-east-1` in the code | SSC008 | From configuration |

## Scan it

```sh
cd demo
ssc scan --config broken.ssc.yaml --plan plans/broken.json
ssc scan --config fixed.ssc.yaml --plan plans/fixed.json
```

The plans are real ones, made without an AWS account:

```sh
cd terraform/broken
terraform init
terraform plan -var mode=plan -out demo.tfplan
terraform show -json demo.tfplan > ../../plans/broken.json
```

In `plan` mode every AWS endpoint is a closed port of your own machine, so the provider cannot contact AWS.

## Deploy it

Only deploy the demo to a sandbox account with a budget alert. The default mode creates resources that cost money, such as KMS keys, two small instances in the fixed variant, and a health check. The DNS zone uses a domain that nobody owns, so call the API through its regional endpoints.
