# Replicate what recovery needs

Make sure that keys, secrets, tables, buckets and images exist in the region that takes over.

A failover that starts cleanly can still stop at its first read, because the table, or the key that decrypts it, is in the region that is down. The rule [SSC006](/rules/ssc006/) compares the regions of each resource on a recovery path with your operating regions.

## DynamoDB

Add a replica for each operating region. In the outage of October 2025, AWS reports that global tables [kept answering in the other regions](https://aws.amazon.com/message/101925/), with longer replication lag.

```
resource "aws_dynamodb_table" "payments" {
  # ...
  replica {
    region_name = "us-west-2"
    kms_key_arn = aws_kms_replica_key.payments.arn
  }
}
```

## KMS keys

An ordinary key exists in one region only. Make it a multi-Region key from the start, because an existing key cannot be changed into one:

```
resource "aws_kms_key" "payments" {
  multi_region = true
}

resource "aws_kms_replica_key" "payments" {
  provider        = aws.west
  primary_key_arn = aws_kms_key.payments.arn
}
```

## Secrets, buckets and images

- **Secrets Manager:** add a `replica` block for each region. Read the secret in the region where the code runs.
- **S3:** replicate to a bucket that exists in the other region. Do not create it during recovery. See [SSC010](/rules/ssc010/).
- **ECR:** turn on replication, so that the standby does not pull images from the region that is down.

## Read locally

A replica helps only if the code uses it. A client with a fixed region still talks to the old one. The rule [SSC008](/rules/ssc008/) finds those.
