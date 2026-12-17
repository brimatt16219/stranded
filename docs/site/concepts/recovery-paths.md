# Recovery paths

A recovery path is everything that runs to bring a service back during an incident.

It can be a Lambda function that an alarm starts, a Step Functions state machine, a Systems Manager runbook, a GitHub Actions workflow, a Terraform module, or a script that someone runs by hand.

## Why you declare them

Control-plane calls are fine in normal operation. Your pipeline creates roles every day, and nothing is wrong with that. The same call becomes a problem when it runs during an outage. `ssc` cannot tell from the code which is which, so you say it in `ssc.yaml`. Everything that you do not declare counts as normal operation.

## What ssc follows

From each declared entry, `ssc` follows the connections that it can see:

- A state machine to the functions and API calls in its definition
- A function to its source code and to the SDK calls in it
- A workflow or script to the AWS CLI commands, the deployments and the other scripts that it runs
- A function to its role, and to the tables, keys, buckets and secrets that it uses

The result is a graph. To look at it, run `ssc graph --out graph.mmd`. GitHub and many editors can draw Mermaid files.

## Tags

You can also mark recovery code where it lives. Put `ssc:recovery` into a comment, or give a resource the tag `ssc:recovery` = `true`. If something is tagged but no path runs it, [SSC011](/rules/ssc011/) tells you. This catches new recovery code that nobody added to the configuration.

## When static analysis is not enough

A client that passes through several layers, or an operation whose name is chosen at run time, can escape analysis. `ssc` reports calls that it could not resolve as [SSC000](/rules/ssc000/). To find the ones that it did not even see, compare with what really happened:

```
ssc cloudtrail --logs ./trail --role arn:aws:iam::123456789012:role/failover --since 7d
```
