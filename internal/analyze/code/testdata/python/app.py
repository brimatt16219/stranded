import os
import boto3

REGION = "us-east-1"
route53 = boto3.client("route53", region_name=REGION)
sts = boto3.client("sts", endpoint_url="https://sts.amazonaws.com")
session = boto3.Session(region_name="us-west-2")


def scaling():
    return boto3.client("autoscaling", region_name=os.environ["AWS_REGION"])


class Failover:
    def __init__(self):
        self.table = boto3.resource("dynamodb").Table("payments")
        self.cw = session.client("cloudwatch")

    def run(self, name):
        route53.change_resource_record_sets(HostedZoneId="Z1", ChangeBatch={})
        sts.get_caller_identity()
        scaling().set_desired_capacity(AutoScalingGroupName="standby", DesiredCapacity=4)
        self.table.put_item(Item={})
        self.cw.put_metric_data(Namespace="failover", MetricData=[])
        getattr(route53, name)()
        for page in route53.get_paginator("list_hosted_zones").paginate():
            pass
        route53.get_waiter("resource_record_sets_changed").wait(Id="x")
        boto3.client("s3").create_bucket(Bucket="payments-failover")
        route53.not_an_operation()
        print(f"{name}".upper())
