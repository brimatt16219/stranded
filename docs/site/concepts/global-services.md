# Global services

Some services look as if they were everywhere, but can only be changed in one region.

IAM, Route 53 and CloudFront work in every region. Their data planes are spread over the world. Their control planes are not: you can only change them through one region, and for most of them it is `us-east-1`.

When that region has trouble, what you configured earlier keeps working. Roles can be used, DNS answers, and distributions serve. But nobody can create a role, change a record, or move a distribution to another origin.

## Three traps

**The control plane is somewhere else.** A script that runs in `us-west-2` and creates an IAM role still depends on `us-east-1`. The rule [SSC001](/rules/ssc001/) finds these calls.

**The endpoint is global.** `sts.amazonaws.com` has no region in its name. It is hosted in `us-east-1`, and `sts.us-west-2.amazonaws.com` is not. The rule [SSC003](/rules/ssc003/) finds global endpoints.

**The service is regional, but the operation is not.** S3 objects are served in their own region. Creating a bucket or changing its policy depends on `us-east-1`.

## The full list

The [knowledge base](/kb/) lists all global services with the region of their control plane, together with the operations that reach into another region.
