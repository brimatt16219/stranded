"""Moves traffic of the payments API to the standby region.

This variant is broken on purpose. Every step needs something that can be down
during the outage it is meant to fix. Compare it with ../fixed/failover.py.
"""
# ssc:recovery

import os

import boto3

REGION = os.environ["AWS_REGION"]

sts = boto3.client("sts", region_name=REGION, endpoint_url="https://sts.amazonaws.com")
payments = boto3.client("dynamodb", region_name="us-east-1")
autoscaling = boto3.client("autoscaling", region_name=REGION)
route53 = boto3.client("route53", region_name=REGION)


def handler(event, context):
    account = sts.get_caller_identity()["Account"]
    payments.put_item(
        TableName=os.environ["PAYMENTS_TABLE"],
        Item={"id": {"S": "failover"}, "account": {"S": account}},
    )
    autoscaling.set_desired_capacity(
        AutoScalingGroupName=os.environ["STANDBY_GROUP"],
        DesiredCapacity=4,
    )
    route53.change_resource_record_sets(
        HostedZoneId=os.environ["HOSTED_ZONE_ID"],
        ChangeBatch={
            "Changes": [
                {
                    "Action": "UPSERT",
                    "ResourceRecordSet": {
                        "Name": os.environ["API_RECORD"],
                        "Type": "CNAME",
                        "TTL": 60,
                        "ResourceRecords": [{"Value": os.environ["STANDBY_ENDPOINT"]}],
                    },
                }
            ]
        },
    )
    return {"failed_over": True}


if __name__ == "__main__":
    print(handler({}, None))
