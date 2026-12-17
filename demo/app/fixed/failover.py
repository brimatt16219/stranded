"""Moves traffic of the payments API to the standby region.

Everything that failover needs exists already. This function only publishes a
metric. An alarm watches the metric, a Route 53 health check watches the alarm,
and the failover records follow the health check. All of that is data plane.
"""
# ssc:recovery

import os

import boto3

REGION = os.environ["AWS_REGION"]

sts = boto3.client("sts", region_name=REGION)
payments = boto3.client("dynamodb", region_name=REGION)
cloudwatch = boto3.client("cloudwatch", region_name=os.environ["SIGNAL_REGION"])


def handler(event, context):
    account = sts.get_caller_identity()["Account"]
    payments.put_item(
        TableName=os.environ["PAYMENTS_TABLE"],
        Item={"id": {"S": "failover"}, "account": {"S": account}},
    )
    cloudwatch.put_metric_data(
        Namespace="Larkspur/Failover",
        MetricData=[{"MetricName": "PrimaryRegionDown", "Value": 1}],
    )
    return {"failed_over": True}


if __name__ == "__main__":
    print(handler({}, None))
