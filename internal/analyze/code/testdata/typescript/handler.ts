// ssc:recovery
import { Route53Client, ChangeResourceRecordSetsCommand, ListHostedZonesCommand } from "@aws-sdk/client-route-53";
import { STSClient, GetCallerIdentityCommand } from "@aws-sdk/client-sts";
import { AutoScalingClient, SetDesiredCapacityCommand } from "@aws-sdk/client-auto-scaling";
import * as AWS from "aws-sdk";
const { DynamoDBClient, PutItemCommand } = require("@aws-sdk/client-dynamodb");

const region = "us-east-1";
const dns = new Route53Client({ region });
const sts = new STSClient({ region: process.env.AWS_REGION, endpoint: "https://sts.amazonaws.com" });
const makeScaling = () => new AutoScalingClient({});

class Failover {
  private table = new DynamoDBClient({ region: "us-west-2" });

  constructor(private readonly scaling: AutoScalingClient) {}

  async run(name: string, command: unknown): Promise<void> {
    await dns.send(new ChangeResourceRecordSetsCommand({ HostedZoneId: "Z1", ChangeBatch: { Changes: [] } }));
    await sts.send(new GetCallerIdentityCommand({}));
    const list = new ListHostedZonesCommand({});
    await dns.send(list);
    await this.scaling.send(new SetDesiredCapacityCommand({ AutoScalingGroupName: "standby", DesiredCapacity: 4 }));
    await makeScaling().send(new SetDesiredCapacityCommand({ AutoScalingGroupName: "standby", DesiredCapacity: 0 }));
    await this.table.send(new PutItemCommand({ TableName: "payments", Item: {} }));
    await dns.send(command as any);
    const old = new AWS.S3({ region: "eu-west-1" });
    await old.createBucket({ Bucket: `payments-${name}` }).promise();
    await (old as any)[name]();
  }
}

export const handler = async () => new Failover(makeScaling()).run("x", null);
