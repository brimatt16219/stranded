# Stranded

**Will your failover survive the outage it was built for?**

On October 20, 2025, parts of AWS stopped working in `us-east-1`. Some systems with a second region went down as well, because their failover needed something that was broken too: a DNS change, a new role, or a new instance.

Stranded (CLI: `ssc`) finds such steps in your infrastructure, code and pipelines. It then proves the fix with a blackout drill, which runs your recovery while the control planes are denied to it.

```
$ ssc scan --config demo/broken.ssc.yaml --plan demo/plans/broken.json

Recovery path regional-failover

  error      SSC002  DNS edit for failover
    where:      app/broken/failover.py:30
    what:       Route 53 ChangeResourceRecordSets
    plane:      control plane in us-east-1
    why:        The path changes Route 53 records, which needs the Route 53 control plane
                in us-east-1. DNS answers and health checks keep working without it.
    ...
```

## What it does

- **Scans** Terraform, CloudFormation, CDK output, Step Functions, Systems Manager runbooks, GitHub Actions and shell scripts, and AWS SDK calls in Go, Python, TypeScript, JavaScript and Java. Nothing is executed, and no AWS account is needed.
- **Explains** every finding with the place in your code, a fix, and the AWS page behind it. All facts are in a [knowledge base](kb/aws) with sources and retrieval dates.
- **Drills** your recovery in a sandbox account, or on your own machine with LocalStack.
- **Compares** its findings with the calls in your CloudTrail logs, to show what static analysis missed.
- **Fits into CI** with SARIF reports and a [GitHub Action](action/action.yml).

## Try it

There is no release yet. Building needs [Go](https://go.dev/dl/) 1.27.5 or later and a C compiler.

```
git clone https://github.com/brimatt16219/stranded
cd stranded
CGO_ENABLED=1 go install ./cmd/ssc
ssc scan --config demo/broken.ssc.yaml --plan demo/plans/broken.json
```

Then run `ssc init` in your own repository and declare what runs during an incident. [Getting started](https://brimatt16219.github.io/stranded/getting-started/) takes about ten minutes.

## What it cannot do

Static analysis misses calls that are built at run time, and the knowledge base covers what AWS documents. A clean scan and a passing drill are good evidence, but no guarantee that a failover works. Version 0.1 is for AWS only.

`ssc drill` is the only command that changes anything in AWS. It runs only in accounts that you have marked as a sandbox. Read [how drills stay safe](https://brimatt16219.github.io/stranded/security/) before you use it.

## Documentation

- [Documentation](https://brimatt16219.github.io/stranded/), with concepts, guides, rules and reference
- [Demo](demo/README.md): one failover, broken and fixed
- [Specification](spec/SPEC.md) and [design decisions](docs/decisions/README.md)
- [State of the project](docs/dev/FINAL-REPORT.md), with test results and known limits
- [Contributing](CONTRIBUTING.md) and [security policy](SECURITY.md)

Stranded is an independent project. It is not affiliated with or endorsed by Amazon Web Services. It is licensed under [Apache-2.0](LICENSE).
