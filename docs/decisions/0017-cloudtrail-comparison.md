# ADR-0017: What the CloudTrail comparison counts

- Status: Accepted
- Date: 2026-12-16

## Context

The spec asks to compare the calls in CloudTrail logs with the static findings and to report what static analysis missed. Event names differ from API names in places, 95 services have no event source in their model, and AWS services make calls on behalf of a role.

## Decision

1. Events are matched to a role by the ARN of the session issuer, or else by account and role name in the ARN of the session.
2. An event is identified by its source and name. Version suffixes such as `20150331v2` are removed, and the S3 events whose names differ from the API are translated. If the source is not in the models, the first label of its host name is looked up like any other service name. Events that still match nothing are listed by name.
3. The events of a role are compared with the calls of the compute that assumes it, or with every call of the paths that name it.
4. A call in the logs that the graph lacks is an analyzer gap. Control-plane gaps come first. Calls that AWS services made for the role are listed separately, because source code cannot show them.
5. The command exits with 0 when it could compare. Gaps are information about the analyzers and not findings about the system.
6. Request parameters are never kept. An S3 address is read with list and get requests only, through the standard credential chain.

## Alternatives considered

Failing on gaps was rejected, because data events are often missing from trails, so the result would depend on how the trail is set up.

## Consequences

The output reminds the reader that data events appear only if the trail records them. A call that is "not seen" is therefore no proof that it is never made.
