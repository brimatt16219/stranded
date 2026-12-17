# Getting started

Install ssc, scan the demo, run a drill on your own machine, and then declare your own recovery path.

This takes about ten minutes. Nothing here needs an AWS account.

## Install

There is no release yet, so you build `ssc` from source. You need [Go](https://go.dev/dl/) 1.27.5 or later and a C compiler, because the code parsers are written in C. On Windows, [Zig](https://ziglang.org/download/) works as one if you set `CC` to `zig cc`.

```
git clone https://github.com/brimatt16219/stranded
cd stranded
CGO_ENABLED=1 go install ./cmd/ssc
ssc --version
```

## Scan the demo

The repository has a fictional payments API whose failover is broken on purpose:

```
ssc scan --config demo/broken.ssc.yaml --plan demo/plans/broken.json
```

The scan ends with exit code 1. It lists six errors and three warnings, among them a DNS change, a global endpoint and a table that exists in one region only. Each finding names the file and line, says why it matters, and cites the AWS page behind it. To read more about one of them, use its ID:

```
ssc explain SSC002
```

The fixed variant has none of these problems:

```
ssc scan --config demo/fixed.ssc.yaml --plan demo/plans/fixed.json
```

One finding is left, [SSC012](/rules/ssc012/). It says that nobody has drilled this path yet.

## Run a drill

A drill runs the failover while its control planes are denied. This one uses LocalStack, so it needs Docker, Terraform, Python with `boto3`, and the AWS CLI:

```
docker compose up --detach --wait
demo/drill.sh fixed
```

The drill passes, and its report is in `demo/.ssc/drills`. Scan the fixed variant again, and SSC012 is gone. `demo/drill.sh broken` shows what a failing drill looks like.

## Declare your own recovery path

Go to your own repository and let `ssc` write a starter file:

```
ssc init
```

It detects your Terraform, CloudFormation and workflow files. It cannot know what runs during an incident, so you add that part:

```
operating_regions: [us-east-1, us-west-2]

recovery_paths:
  - name: regional-failover
    runs:
      - lambda: failover-orchestrator
        code: services/failover
      - script: ops/promote-replica.sh
    roles: ["arn:aws:iam::123456789012:role/failover"]
```

Then run `ssc scan`. The [configuration reference](/reference/configuration/) has every setting.

## Next steps

- [Put the scan into your pull requests](/guides/ci/)
- [Understand what static stability asks for](/concepts/static-stability/)
- [Run drills in a sandbox account](/guides/drills/)
