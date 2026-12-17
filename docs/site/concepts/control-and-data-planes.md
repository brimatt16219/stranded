# Control planes and data planes

Every AWS service has two halves, and they fail differently.

The **data plane** does the daily work of a service. It answers a DNS query, writes an item, checks a permission, or keeps an instance running.

The *control plane* changes things. It creates a role, edits a DNS record, or launches an instance. It has more moving parts than the data plane and handles far fewer requests, so it is [more likely to fail](https://docs.aws.amazon.com/whitepapers/latest/aws-fault-isolation-boundaries/control-planes-and-data-planes.html).

| Service | Data plane | Control plane |
| --- | --- | --- |
| Route 53 | Answering queries, health checks | `ChangeResourceRecordSets` |
| IAM | Checking permissions | `CreateRole` |
| DynamoDB | `PutItem` | `CreateTable` |
| EC2 | An instance that is running | `RunInstances` |

## Why it matters for recovery

Recovery runs at the worst moment. If a step needs a control plane, that step has to work while parts of the provider do not. If it needs only data planes, the odds are much better.

The difference is hard to see in code. `put_item` and `create_table` are two methods of the same client, but only one of them belongs in a failover.

## How ssc decides

`ssc` looks up every AWS call in its [knowledge base](/kb/), which cites an AWS page for each fact. For operations that no fact names, it uses the access levels in the AWS Service Authorization Reference where they settle the question. Everything else is *unclassified*, and `ssc` says so instead of guessing.
