# Static stability

A system is statically stable if it keeps working during an outage without having to change anything.

AWS uses this term in its guidance on [fault isolation](https://docs.aws.amazon.com/whitepapers/latest/aws-fault-isolation-boundaries/static-stability.html). The idea is simple. During an outage, making changes is the thing that is most likely to fail. So prepare everything before, and let recovery only *use* what is there.

## What that looks like

| Step | Needs a change | Is prepared |
| --- | --- | --- |
| Capacity | Scale the standby group from 0 to 4 | The group already has the size it needs |
| Traffic | Rewrite a DNS record | Failover records follow a health check |
| Permissions | Create an emergency role | The role exists and is only assumed |
| Data | Restore a backup in the other region | A replica is there already |
| Code | Deploy the standby stack | The stack is deployed all the time |

## What it costs

Standby capacity costs money while nothing is wrong, and replicas do too. `ssc` does not tell you that every system needs both regions at full size. It tells you which steps of your plan depend on changes, so that you decide with open eyes. If you accept a risk, write it down as a [suppression](/reference/configuration/#suppressions) with a reason and an end date.

## What ssc cannot promise

A clean scan and a passing drill show that a path does not need the control planes that `ssc` knows about. They do not show that your data is complete, that the standby can take the load, or that the next outage will look like the last one.
