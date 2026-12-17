# Fail over DNS without editing it

Let DNS follow a signal that is prepared in advance, instead of changing records during the outage.

Changing a Route 53 record needs the Route 53 control plane in `us-east-1`. Answering queries and running health checks does not. So put both answers into DNS before the outage, and let a health check choose between them. The rule [SSC002](/rules/ssc002/) finds failovers that edit records.

## With a metric

This is what the demo does. It needs no extra service. An alarm in the standby region watches a metric, a health check watches the alarm, and two failover records follow the health check:

```
resource "aws_cloudwatch_metric_alarm" "failover" {
  provider            = aws.west
  alarm_name          = "primary-region-down"
  namespace           = "Payments/Failover"
  metric_name         = "PrimaryRegionDown"
  statistic           = "Maximum"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  threshold           = 1
  period              = 60
  evaluation_periods  = 1
  treat_missing_data  = "ignore"
}

resource "aws_route53_health_check" "primary" {
  type                            = "CLOUDWATCH_METRIC"
  cloudwatch_alarm_name           = aws_cloudwatch_metric_alarm.failover.alarm_name
  cloudwatch_alarm_region         = "us-west-2"
  insufficient_data_health_status = "LastKnownStatus"
}
```

To fail over, publish the metric. That is a single data-plane call in the region that takes over:

```
aws cloudwatch put-metric-data --region us-west-2 \
  --namespace Payments/Failover --metric-name PrimaryRegionDown --value 1
```

The complete example is in [the demo](https://github.com/brimatt16219/stranded/tree/main/demo/terraform/fixed).

## With ARC routing controls

Amazon Application Recovery Controller has switches that are made for this. A routing control is a health check that you turn on or off. Its state is changed through a cluster with five regional endpoints, and that is data plane:

```
aws route53-recovery-cluster update-routing-control-state \
  --endpoint-url "$CLUSTER_ENDPOINT" --region "$CLUSTER_REGION" \
  --routing-control-arn "$CONTROL" --routing-control-state On
```

Two things to prepare: store the five endpoints with your recovery code, because looking them up is control plane, and try the next endpoint if one does not answer.

## Is accelerated recovery enough?

Route 53 can fail its control plane over to `us-west-2` for public zones that enabled [accelerated recovery](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/accelerated-recovery.html) beforehand. AWS gives a recovery time objective of 60 minutes. That helps when a record must be changed, but it is still a control plane, and 60 minutes is long for a failover. `ssc` keeps reporting the change.
