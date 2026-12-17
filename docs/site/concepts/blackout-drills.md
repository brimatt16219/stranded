# Blackout drills

A blackout drill runs your recovery while the control planes that it should not need are denied to it.

A test on an ordinary day proves little, because on an ordinary day everything works. A drill takes that comfort away.

## What happens in a drill

1. `ssc` checks that the drill is allowed. In AWS it only runs in an account that is marked as a sandbox.
2. It writes down what it is about to change, so that the change can always be undone.
3. It attaches an inline policy named `ssc-blackout` to each recovery role. The policy denies every control-plane action that the knowledge base names as unsafe for recovery.
4. It starts the recovery and waits for it to succeed or fail.
5. It removes the policy. This happens after success, failure, a timeout, an interrupt or a crash of the drill itself.
6. It collects the calls that the role made and writes a report.

## Reading the report

The report is JSON and Markdown, in `.ssc/drills` next to your configuration. It says whether the recovery worked, how long it took, and which calls were denied. Every denied call is a dependency that can be missing in a real outage, even if the recovery coped without it.

The report also compares the drill with the static findings. A denied call that the scan did not predict is a gap in the analysis, and worth a look.

## Local and real drills

| | Local | Sandbox account |
| --- | --- | --- |
| Runs against | LocalStack on your machine | AWS |
| Who enforces the policy | A gateway that `ssc` puts in front of LocalStack | AWS IAM |
| What runs | The commands in `drill.local` | Your real function, state machine, workflow or script |
| Good for | Every pull request | Evidence that recovery was tested |

A drill in AWS has one limit that a local drill does not have. IAM never denies `sts:GetCallerIdentity`, so a drill cannot block it. If it goes to the global endpoint, the report says so.

To run one, read [Run drills safely](/guides/drills/) first.
