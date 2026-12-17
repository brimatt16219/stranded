"""The payments API. It only writes to one table."""

import json
import os

import boto3

table = boto3.resource("dynamodb").Table(os.environ["PAYMENTS_TABLE"])


def handler(event, context):
    payment = json.loads(event.get("body") or "{}")
    table.put_item(Item={"id": payment["id"], "amount": str(payment["amount"])})
    return {"statusCode": 202, "body": json.dumps({"id": payment["id"]})}
