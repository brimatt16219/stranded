# Use regional STS endpoints

Ask for credentials in the region where the recovery runs, and not at the global endpoint.

The global endpoint `sts.amazonaws.com` is hosted in `us-east-1`. Since April 2025, AWS serves many requests to it in the region that they come from, but with conditions, and it still recommends regional endpoints. The rule [SSC003](/rules/ssc003/) finds global endpoints, and the [knowledge base](/kb/) has the details.

## In code

Give the client the region that the code runs in, and no endpoint:

```
sts = boto3.client("sts", region_name=os.environ["AWS_REGION"])
```

## In configuration

Current versions of the AWS SDKs and the CLI use regional endpoints by default. Older ones may not. To be sure, set it where the recovery runs:

```
AWS_STS_REGIONAL_ENDPOINTS=regional
```

AWS lists [how each SDK behaves](https://docs.aws.amazon.com/sdkref/latest/guide/feature-sts-regionalized-endpoints.html).

## For people

Sign-in has a global endpoint too. Before the next outage, write the address of the regional console into your runbook, for example `https://us-west-2.console.aws.amazon.com`, and try whether your people can sign in there. If your identity provider sends them to `signin.aws.amazon.com`, add a regional address to it.
