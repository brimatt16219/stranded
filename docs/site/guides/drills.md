# Run drills safely

Prepare a sandbox account, set up a drill, and clean up if something goes wrong.

Start with local drills. They need no account and cannot reach one. Move on to a sandbox account when a local drill passes.

## Set up a local drill

Say in `ssc.yaml` how the recovery runs as ordinary commands:

```
recovery_paths:
  - name: regional-failover
    # runs, roles ...
    drill:
      region: us-west-2
      timeout: 5m
      local:
        commands:
          - [python, services/failover/handler.py]
          - [bash, ops/promote-replica.sh]
        env:
          PAYMENTS_TABLE: payments
```

The role, the tables and whatever else the commands use must exist in LocalStack. Deploy them with your own Terraform, as [the demo](https://github.com/brimatt16219/stranded/tree/main/demo) does. Then:

```
ssc drill --local regional-failover
```

The commands get dummy credentials and an endpoint on your machine. Your AWS profile, tokens and proxy settings are removed from their environment, and connections to anywhere else through the proxy settings are refused.

## Prepare a sandbox account

A drill in AWS attaches a policy that denies a lot. Do this only in an account that holds nothing you care about.

1. Create a separate account with a budget alert, and deploy your system to it.
2. Mark it. Either list it under `sandbox_accounts` in `ssc.yaml`, or give it the tag `ssc:sandbox` = `true` in AWS Organizations.
3. Use credentials for that account. They need the permissions listed under [Security](/security/#permissions).

## Say how to start the recovery

Set exactly one trigger. The success signals are optional:

```
    drill:
      trigger:
        stepfunction: arn:aws:states:us-west-2:123456789012:stateMachine:drain-and-promote
      success:
        url: https://api.example.com/health
      region: us-west-2
      timeout: 15m
```

## Run it

```
ssc drill regional-failover --account 123456789012 --i-understand-this-is-a-sandbox
```

After the recovery, `ssc` waits ten minutes for CloudTrail to deliver the events. You can change that with `--trail-wait`. The blackout is already gone at that point.

CloudTrail records only management events there, and no data-plane calls such as `PutItem`. A drill in which no call of the recovery roles was seen fails, because it proves nothing. If your recovery makes data-plane calls only, let it begin with `sts:GetCallerIdentity` at the regional endpoint. That call is always recorded.

The exit code is 0 if the drill passed, 2 if it failed, and 3 if it was refused.

## If something goes wrong

`ssc` removes the policy even if you press Ctrl+C. If the process is killed, or the machine loses its connection, the policy can stay. Then run:

```
ssc drill cleanup
```

It reads the record in `.ssc/drill-state.json`. If that file is lost, name the role:

```
ssc drill cleanup --role arn:aws:iam::123456789012:role/failover
```

You can also delete the inline policy `ssc-blackout` from the role in the IAM console. Nothing else was changed, except for an experiment of the Fault Injection Service if you configured one.
