# Questions and answers

Short answers to what people ask first.

## Does a clean scan mean that my failover works?

No. It means that `ssc` found no step that needs a control plane it knows to be unsafe. Data, capacity and everything outside AWS are up to you. A [drill](/concepts/blackout-drills/) tells you more than a scan.

## My failover has used a DNS change for years. Is that wrong?

It works as long as the Route 53 control plane works. The question is whether you want to depend on that during an outage of `us-east-1`. [The alternative](/guides/dns-failover/) is usually a small change.

## We do not run in us-east-1. Does this matter to us?

Yes. IAM, Route 53, CloudFront and others are changed through `us-east-1`, wherever you run. See [global services](/concepts/global-services/).

## Does ssc need AWS credentials?

Not for a scan. Only drills in AWS and reading CloudTrail logs from S3 use them.

## Where do the facts come from?

From AWS documentation. Every fact in the [knowledge base](/kb/) cites its page and the day we read it. If you find one that is wrong or out of date, please open an issue.

## Which languages can it read?

Go, Python, TypeScript, JavaScript and Java, as well as shell scripts. A call that is built at run time, or hidden in a library, can be missed. `ssc cloudtrail` finds such gaps in your logs.

## Is it made by AWS?

No. It builds on guidance that AWS publishes, but it is an independent project.
